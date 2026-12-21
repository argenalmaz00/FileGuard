/*
 * FileGuard MiniFilter - policy storage, evaluation and event ring.
 */
#include "fg.h"

typedef struct _FG_RULE_ENTRY {
    BOOLEAN Used;
    ULONG Id;
    ULONG Mode;
    ULONG AccessMask;
    ULONG Flags;
    ULONG PathCount;
    UNICODE_STRING Paths[FG_MAX_RULE_PATHS];
} FG_RULE_ENTRY;

typedef struct _FG_PROC_ENTRY {
    BOOLEAN Used;
    BOOLEAN Deny;   /* TRUE: explicit deny list entry, FALSE: rule process list */
    ULONG RuleId;
    UNICODE_STRING ImagePath;
} FG_PROC_ENTRY;

typedef struct _FG_EXCEPTION_ENTRY {
    BOOLEAN Used;
    ULONG RuleId;
    UNICODE_STRING Process;
    UNICODE_STRING Path;
} FG_EXCEPTION_ENTRY;

static EX_PUSH_LOCK g_RuleLock;
static EX_PUSH_LOCK g_EventLock;
static FG_RULE_ENTRY g_Rules[FG_MAX_RULES];
static FG_PROC_ENTRY g_Procs[FG_MAX_PROCS];
static FG_EXCEPTION_ENTRY g_Exceptions[FG_MAX_EXCEPTIONS];
static ULONG g_RuleCount;
static ULONG g_ProcCount;
static ULONG g_ExceptionCount;
static volatile LONG g_Enabled;

static FG_EVENT *g_EventRing;
static ULONG g_EventHead;
static ULONG g_EventTail;
static ULONG g_DroppedEvents;
static ULONGLONG g_TotalAllowed;
static ULONGLONG g_TotalBlocked;

static PWSTR FgAllocCopy(_In_reads_(Chars) const WCHAR *Src, ULONG Chars)
{
    SIZE_T bytes;
    PWSTR buf;

    if (Chars == 0 || Chars >= FG_MAX_PATH) {
        return NULL;
    }
    bytes = (SIZE_T)Chars * sizeof(WCHAR);
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, bytes, FG_TAG);
    if (buf != NULL) {
        RtlCopyMemory(buf, Src, bytes);
    }
    return buf;
}

static VOID FgFreeUnicode(_Inout_ PUNICODE_STRING String)
{
    if (String->Buffer != NULL) {
        ExFreePool(String->Buffer);
    }
    String->Buffer = NULL;
    String->Length = 0;
    String->MaximumLength = 0;
}

static VOID FgClearRuleLocked(_Inout_ FG_RULE_ENTRY *Rule)
{
    ULONG i;
    for (i = 0; i < FG_MAX_RULE_PATHS; i++) {
        FgFreeUnicode(&Rule->Paths[i]);
    }
    RtlZeroMemory(Rule, sizeof(*Rule));
}

static VOID FgRemoveProcsForRuleLocked(ULONG RuleId)
{
    ULONG i;
    for (i = 0; i < FG_MAX_PROCS; i++) {
        if (g_Procs[i].Used && g_Procs[i].RuleId == RuleId) {
            FgFreeUnicode(&g_Procs[i].ImagePath);
            RtlZeroMemory(&g_Procs[i], sizeof(g_Procs[i]));
            if (g_ProcCount > 0) {
                g_ProcCount--;
            }
        }
    }
}

static VOID FgRemoveExceptionsForRuleLocked(ULONG RuleId, BOOLEAN All)
{
    ULONG i;
    for (i = 0; i < FG_MAX_EXCEPTIONS; i++) {
        if (g_Exceptions[i].Used && (All || g_Exceptions[i].RuleId == RuleId)) {
            FgFreeUnicode(&g_Exceptions[i].Process);
            FgFreeUnicode(&g_Exceptions[i].Path);
            RtlZeroMemory(&g_Exceptions[i], sizeof(g_Exceptions[i]));
            if (g_ExceptionCount > 0) {
                g_ExceptionCount--;
            }
        }
    }
}

NTSTATUS FgInitPolicy(VOID)
{
    ExInitializePushLock(&g_RuleLock);
    ExInitializePushLock(&g_EventLock);
    RtlZeroMemory(g_Rules, sizeof(g_Rules));
    RtlZeroMemory(g_Procs, sizeof(g_Procs));
    RtlZeroMemory(g_Exceptions, sizeof(g_Exceptions));
    g_RuleCount = 0;
    g_ProcCount = 0;
    g_ExceptionCount = 0;
    g_EventHead = 0;
    g_EventTail = 0;
    g_DroppedEvents = 0;
    g_TotalAllowed = 0;
    g_TotalBlocked = 0;
    g_Enabled = 1;

    g_EventRing = ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        (SIZE_T)FG_EVENT_RING_SIZE * sizeof(FG_EVENT),
        FG_TAG);
    if (g_EventRing == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_EventRing, (SIZE_T)FG_EVENT_RING_SIZE * sizeof(FG_EVENT));
    return STATUS_SUCCESS;
}

VOID FgCleanupPolicy(VOID)
{
    ULONG i;

    ExAcquirePushLockExclusive(&g_RuleLock);
    for (i = 0; i < FG_MAX_RULES; i++) {
        if (g_Rules[i].Used) {
            FgClearRuleLocked(&g_Rules[i]);
        }
    }
    for (i = 0; i < FG_MAX_PROCS; i++) {
        if (g_Procs[i].Used) {
            FgFreeUnicode(&g_Procs[i].ImagePath);
            g_Procs[i].Used = FALSE;
        }
    }
    for (i = 0; i < FG_MAX_EXCEPTIONS; i++) {
        if (g_Exceptions[i].Used) {
            FgFreeUnicode(&g_Exceptions[i].Process);
            FgFreeUnicode(&g_Exceptions[i].Path);
            g_Exceptions[i].Used = FALSE;
        }
    }
    g_RuleCount = 0;
    g_ProcCount = 0;
    g_ExceptionCount = 0;
    ExReleasePushLockExclusive(&g_RuleLock);

    if (g_EventRing != NULL) {
        ExFreePool(g_EventRing);
        g_EventRing = NULL;
    }
}

BOOLEAN FgIsActive(VOID)
{
    return (g_Enabled != 0 && g_RuleCount != 0);
}

VOID FgSetEnabled(_In_ BOOLEAN Enabled)
{
    InterlockedExchange(&g_Enabled, Enabled ? 1 : 0);
}

static BOOLEAN FgCharEqualCI(WCHAR A, WCHAR B)
{
    return RtlUpcaseUnicodeChar(A) == RtlUpcaseUnicodeChar(B);
}

static BOOLEAN FgUnicodeEqualCI(_In_ PCUNICODE_STRING A, _In_ PCUNICODE_STRING B)
{
    ULONG i, chars;

    if (A->Length != B->Length) {
        return FALSE;
    }
    chars = A->Length / sizeof(WCHAR);
    for (i = 0; i < chars; i++) {
        if (!FgCharEqualCI(A->Buffer[i], B->Buffer[i])) {
            return FALSE;
        }
    }
    return TRUE;
}

/* Case-insensitive suffix test, treating '/' as '\'. */
static BOOLEAN FgPathEndsWithCI(_In_reads_(Chars) const WCHAR *Path, ULONG Chars, _In_z_ const WCHAR *Suffix)
{
    ULONG slen = 0;
    ULONG start, i;

    while (Suffix[slen] != L'\0') {
        slen++;
    }
    if (Path == NULL || Chars < slen) {
        return FALSE;
    }
    start = Chars - slen;
    for (i = 0; i < slen; i++) {
        WCHAR a = Path[start + i];
        if (a == L'/') {
            a = L'\\';
        }
        if (!FgCharEqualCI(a, Suffix[i])) {
            return FALSE;
        }
    }
    return TRUE;
}

/*
 * FileGuard's own executables must always be able to work with protected
 * objects (the GUI editor, the service), regardless of rules, modes, deny
 * lists and exceptions. Only the path tail is compared so that both DOS
 * paths (C:\Program Files\FileGuard\bin\...) and NT device paths
 * (\Device\HarddiskVolumeX\Program Files\FileGuard\bin\...) match.
 */
static BOOLEAN FgIsSelfProcess(_In_opt_ PCUNICODE_STRING ImagePath)
{
    ULONG chars;

    if (ImagePath == NULL || ImagePath->Buffer == NULL || ImagePath->Length == 0) {
        return FALSE;
    }
    chars = ImagePath->Length / sizeof(WCHAR);
    return FgPathEndsWithCI(ImagePath->Buffer, chars, L"\\FileGuard\\bin\\fileguard-gui.exe") ||
           FgPathEndsWithCI(ImagePath->Buffer, chars, L"\\FileGuard\\bin\\fileguard-service.exe");
}

/*
 * A rule path matches:
 *  - exact object (same path),
 *  - an alternate data stream of the exact object ("<path>:stream"),
 *  - for recursive rules, any descendant ("<path>\...").
 */
static BOOLEAN FgPathMatches(_In_ PCUNICODE_STRING Target, _In_ PCUNICODE_STRING RulePath, BOOLEAN Recursive)
{
    ULONG rlen = RulePath->Length / sizeof(WCHAR);
    ULONG tlen = Target->Length / sizeof(WCHAR);
    ULONG i;
    const WCHAR *t = Target->Buffer;
    const WCHAR *r = RulePath->Buffer;

    if (rlen == 0 || tlen < rlen) {
        return FALSE;
    }
    for (i = 0; i < rlen; i++) {
        if (!FgCharEqualCI(t[i], r[i])) {
            return FALSE;
        }
    }
    if (tlen == rlen) {
        return TRUE;
    }
    if (t[rlen] == L':') {
        return TRUE;
    }
    if (Recursive && t[rlen] == L'\\') {
        return TRUE;
    }
    return FALSE;
}

/* TRUE when `Ancestor` is a strict directory ancestor of `Descendant`:
 * `Ancestor` is a case-insensitive prefix of `Descendant` ending at a
 * backslash boundary. Trailing backslashes of the ancestor are ignored. */
static BOOLEAN FgPathIsStrictAncestor(_In_ PCUNICODE_STRING Ancestor, _In_ PCUNICODE_STRING Descendant)
{
    ULONG alen, dlen, i;

    if (Ancestor->Buffer == NULL || Descendant->Buffer == NULL) {
        return FALSE;
    }
    alen = Ancestor->Length / sizeof(WCHAR);
    dlen = Descendant->Length / sizeof(WCHAR);
    while (alen > 1 && Ancestor->Buffer[alen - 1] == L'\\') {
        alen--;
    }
    if (alen == 0 || alen >= dlen) {
        return FALSE;
    }
    for (i = 0; i < alen; i++) {
        if (!FgCharEqualCI(Ancestor->Buffer[i], Descendant->Buffer[i])) {
            return FALSE;
        }
    }
    return Descendant->Buffer[alen] == L'\\';
}

/* Must be called with g_RuleLock held (shared or exclusive). */
static BOOLEAN FgFindRuleLocked(
    _In_ PCUNICODE_STRING Target,
    _In_ ULONG RequestedMask,
    _Out_ ULONG *OutId,
    _Out_ ULONG *OutMode,
    _Out_ ULONG *OutFlags)
{
    ULONG i, j;
    ULONG bestLen = 0;
    FG_RULE_ENTRY *best = NULL;
    ULONG EffectiveMask = RequestedMask;

    /*
     * "Read" (FG_ACCESS_READ) covers directory browsing: opening a directory
     * to enumerate it is reported as FG_ACCESS_LIST_DIR, so a rule that
     * restricts reading must restrict listing even if it only has the READ
     * bit set (legacy rules saved before listing was folded into reading).
     */
    if ((EffectiveMask & FG_ACCESS_LIST_DIR) != 0) {
        EffectiveMask |= FG_ACCESS_READ;
    }

    for (i = 0; i < FG_MAX_RULES; i++) {
        FG_RULE_ENTRY *rule = &g_Rules[i];
        if (!rule->Used) {
            continue;
        }
        if ((rule->Flags & FG_RULE_FLAG_ENABLED) == 0) {
            continue;
        }
        if ((rule->AccessMask & EffectiveMask) == 0) {
            continue;
        }
        for (j = 0; j < rule->PathCount && j < FG_MAX_RULE_PATHS; j++) {
            UNICODE_STRING *p = &rule->Paths[j];
            if (p->Buffer == NULL || p->Length == 0) {
                continue;
            }
            if (FgPathMatches(Target, p, (rule->Flags & FG_RULE_FLAG_RECURSIVE) != 0)) {
                if (best == NULL || p->Length > bestLen) {
                    best = rule;
                    bestLen = p->Length;
                }
            }
        }
    }
    if (best == NULL) {
        return FALSE;
    }
    *OutId = best->Id;
    *OutMode = best->Mode;
    *OutFlags = best->Flags;
    return TRUE;
}

/* Must be called with g_RuleLock held. Matches one process-list entry
 * (full path or bare image name) against the requestor image path. */
static BOOLEAN FgProcessEntryMatchesImage(_In_ PCUNICODE_STRING Entry, _In_ PCUNICODE_STRING ImagePath)
{
    ULONG k, chars;
    BOOLEAN hasSep = FALSE;

    if (Entry->Buffer == NULL || Entry->Length == 0 ||
        ImagePath->Buffer == NULL || ImagePath->Length == 0) {
        return FALSE;
    }
    if (FgUnicodeEqualCI(Entry, ImagePath)) {
        return TRUE;
    }
    chars = Entry->Length / sizeof(WCHAR);
    for (k = 0; k < chars; k++) {
        if (Entry->Buffer[k] == L'\\' || Entry->Buffer[k] == L'/' || Entry->Buffer[k] == L':') {
            hasSep = TRUE;
            break;
        }
    }
    if (!hasSep) {
        /* Bare image name (for example "notepad.exe"): compare the final component. */
        ULONG imgChars = ImagePath->Length / sizeof(WCHAR);
        ULONG start = imgChars;

        while (start > 0 && ImagePath->Buffer[start - 1] != L'\\' && ImagePath->Buffer[start - 1] != L'/') {
            start--;
        }
        if (imgChars - start == chars) {
            BOOLEAN eq = TRUE;
            for (k = 0; k < chars; k++) {
                if (!FgCharEqualCI(ImagePath->Buffer[start + k], Entry->Buffer[k])) {
                    eq = FALSE;
                    break;
                }
            }
            if (eq) {
                return TRUE;
            }
        }
    }
    return FALSE;
}

/* Must be called with g_RuleLock held. When Deny is TRUE, matches entries of
 * the rule's explicit deny list, otherwise entries of its process list. */
static BOOLEAN FgIsProcessInListLocked(ULONG RuleId, _In_opt_ PCUNICODE_STRING ImagePath, BOOLEAN Deny)
{
    ULONG i;

    if (ImagePath == NULL || ImagePath->Buffer == NULL || ImagePath->Length == 0) {
        return FALSE;
    }
    for (i = 0; i < FG_MAX_PROCS; i++) {
        if (!g_Procs[i].Used || g_Procs[i].RuleId != RuleId || g_Procs[i].Deny != Deny) {
            continue;
        }
        if (FgProcessEntryMatchesImage(&g_Procs[i].ImagePath, ImagePath)) {
            return TRUE;
        }
    }
    return FALSE;
}

/* Must be called with g_RuleLock held. Returns TRUE when the user explicitly
 * allowed ImagePath to access TargetPath under RuleId. The exception path
 * covers the object itself, its alternate data streams and descendants. */
static BOOLEAN FgIsExceptionLocked(
    ULONG RuleId,
    _In_opt_ PCUNICODE_STRING ImagePath,
    _In_opt_ PCUNICODE_STRING TargetPath)
{
    ULONG i;

    if (ImagePath == NULL || ImagePath->Buffer == NULL || ImagePath->Length == 0 ||
        TargetPath == NULL || TargetPath->Buffer == NULL) {
        return FALSE;
    }
    for (i = 0; i < FG_MAX_EXCEPTIONS; i++) {
        if (!g_Exceptions[i].Used || g_Exceptions[i].RuleId != RuleId) {
            continue;
        }
        if (!FgProcessEntryMatchesImage(&g_Exceptions[i].Process, ImagePath)) {
            continue;
        }
        if (FgPathMatches(TargetPath, &g_Exceptions[i].Path, TRUE)) {
            return TRUE;
        }
    }
    return FALSE;
}

/*
 * Captures the SID of the user on whose behalf the current request executes.
 *
 * The subject context is the same one the I/O manager uses for access checks:
 * for a local process it resolves to the process user, for an impersonating
 * thread (for example the SMB server serving a network client) it resolves to
 * the impersonated user. Must be called at PASSIVE_LEVEL; otherwise the event
 * is recorded with an empty SID (shown as "not determined").
 */
static VOID FgCaptureUserSid(
    _Out_writes_bytes_(FG_MAX_SID) UCHAR *Sid,
    _Out_ PULONG SidLength)
{
    SECURITY_SUBJECT_CONTEXT subject;
    PACCESS_TOKEN token;
    PTOKEN_USER user = NULL;
    NTSTATUS status;
    ULONG len;

    *SidLength = 0;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }
    SeCaptureSubjectContext(&subject);
    token = (subject.ClientToken != NULL) ? subject.ClientToken : subject.PrimaryToken;
    if (token != NULL) {
        status = SeQueryInformationToken(token, TokenUser, (PVOID *)&user);
        if (NT_SUCCESS(status) && user != NULL && user->User.Sid != NULL && RtlValidSid(user->User.Sid)) {
            len = RtlLengthSid(user->User.Sid);
            if (len > 0 && len <= FG_MAX_SID) {
                RtlCopyMemory(Sid, user->User.Sid, len);
                *SidLength = len;
            }
        }
        if (user != NULL) {
            ExFreePool(user);
        }
    }
    SeReleaseSubjectContext(&subject);
}

static VOID FgRecordEvent(
    _In_ ULONG Operation,
    _In_ ULONG AccessMask,
    _In_ const FG_EVAL_RESULT *Result,
    _In_ PCUNICODE_STRING Target,
    _In_opt_ PCUNICODE_STRING ProcessImage,
    _In_ ULONG ProcessId,
    _In_ ULONG ThreadId)
{
    LARGE_INTEGER now;
    BOOLEAN push;
    FG_EVENT *ev;
    ULONG chars;
    UCHAR sid[FG_MAX_SID];
    ULONG sidLen = 0;

    KeQuerySystemTime(&now);
    FgCaptureUserSid(sid, &sidLen);

    /* Every access matched by a rule is journaled; the ring buffer bounds memory. */
    push = TRUE;
    UNREFERENCED_PARAMETER(Operation);

    ExAcquirePushLockExclusive(&g_EventLock);

    if (Result->Decision == FG_DECISION_DENY) {
        g_TotalBlocked++;
    } else {
        g_TotalAllowed++;
    }

    if (push) {
        if ((g_EventHead - g_EventTail) >= FG_EVENT_RING_SIZE) {
            g_DroppedEvents++;
        } else {
            ev = &g_EventRing[g_EventHead % FG_EVENT_RING_SIZE];
            RtlZeroMemory(ev, sizeof(*ev));
            ev->Timestamp = now.QuadPart;
            ev->ProcessId = ProcessId;
            ev->ThreadId = ThreadId;
            ev->Operation = Operation;
            ev->AccessMask = AccessMask;
            ev->Decision = Result->Decision;
            ev->Reason = Result->Reason;
            ev->RuleId = Result->RuleId;
            ev->Flags = Result->Flags;

            if (Target != NULL && Target->Buffer != NULL) {
                chars = Target->Length / sizeof(WCHAR);
                if (chars >= FG_MAX_PATH) {
                    chars = FG_MAX_PATH - 1;
                }
                RtlCopyMemory(ev->Path, Target->Buffer, (SIZE_T)chars * sizeof(WCHAR));
                ev->PathChars = chars;
            }
            if (ProcessImage != NULL && ProcessImage->Buffer != NULL) {
                chars = ProcessImage->Length / sizeof(WCHAR);
                if (chars >= FG_MAX_PATH) {
                    chars = FG_MAX_PATH - 1;
                }
                RtlCopyMemory(ev->ProcessImage, ProcessImage->Buffer, (SIZE_T)chars * sizeof(WCHAR));
                ev->ProcChars = chars;
            }
            if (sidLen > 0) {
                RtlCopyMemory(ev->UserSid, sid, sidLen);
                ev->UserSidLength = sidLen;
            }
            g_EventHead++;
        }
    }

    ExReleasePushLockExclusive(&g_EventLock);
}

FG_EVAL_RESULT FgEvaluateAccess(
    _In_ PUNICODE_STRING TargetPath,
    _In_ ULONG RequestedMask,
    _In_ ULONG Operation,
    _In_ PEPROCESS Requestor,
    _In_ ULONG ProcessId,
    _In_ ULONG ThreadId)
{
    FG_EVAL_RESULT res;
    PUNICODE_STRING imagePath = NULL;
    BOOLEAN imageAllocated = FALSE;
    BOOLEAN haveImage = FALSE;
    BOOLEAN found;
    BOOLEAN listed;
    ULONG ruleId = 0, mode = 0, flags = 0;
    BOOLEAN deny = FALSE;
    ULONG reason = FG_REASON_NONE;
    ULONG eventFlags = 0;

    res.Decision = FG_DECISION_ALLOW;
    res.Reason = FG_REASON_NONE;
    res.RuleId = 0;
    res.Flags = 0;

    if (RequestedMask == 0 || g_Enabled == 0 || TargetPath == NULL || TargetPath->Buffer == NULL) {
        return res;
    }

    ExAcquirePushLockShared(&g_RuleLock);
    if (g_RuleCount == 0) {
        ExReleasePushLockShared(&g_RuleLock);
        return res;
    }
    found = FgFindRuleLocked(TargetPath, RequestedMask, &ruleId, &mode, &flags);
    ExReleasePushLockShared(&g_RuleLock);
    if (!found) {
        return res;
    }

    /*
     * Always resolve the requestor image, even for "deny all" rules: the
     * monitoring journal must record the process and its executable path.
     * The result also drives process-list matching for modes 2..5; when the
     * image cannot be resolved those modes fail closed (see below).
     */
    if (FgGetProcessImagePath(Requestor, &imagePath)) {
        imageAllocated = TRUE;
        haveImage = TRUE;
    }

    /*
     * FileGuard's own processes are always allowed: never denied and not
     * journaled, so they do not clutter the event ring. This check runs
     * before any rule, mode, deny list or exception is considered.
     */
    if (haveImage && FgIsSelfProcess(imagePath)) {
        if (imageAllocated && imagePath != NULL) {
            ExFreePool(imagePath);
        }
        return res;
    }

    ExAcquirePushLockShared(&g_RuleLock);
    if (g_Enabled != 0 &&
        FgFindRuleLocked(TargetPath, RequestedMask, &ruleId, &mode, &flags)) {
        listed = FgIsProcessInListLocked(ruleId, imagePath, FALSE);
        if (haveImage && FgIsProcessInListLocked(ruleId, imagePath, TRUE)) {
            /* Explicit deny list overrides every mode of the rule and the
             * per-object exceptions. */
            deny = TRUE;
            reason = FG_REASON_PROCESS_DENIED;
        } else if (haveImage && FgIsExceptionLocked(ruleId, imagePath, TargetPath)) {
            /* Explicit per-object user allow overrides the rule's process
             * lists and mode, including "deny all". */
            deny = FALSE;
            reason = FG_REASON_NONE;
        } else switch (mode) {
        case FG_MODE_DENY_ALL:
            deny = TRUE;
            reason = FG_REASON_DENY_ALL;
            break;
        case FG_MODE_ALLOW_LISTED:
            if (!haveImage || !listed) {
                deny = TRUE;
                reason = FG_REASON_NOT_LISTED;
            }
            break;
        case FG_MODE_DENY_LISTED:
            if (!haveImage) {
                deny = TRUE;
                reason = FG_REASON_NOT_TRUSTED;
            } else if (listed) {
                deny = TRUE;
                reason = FG_REASON_PROCESS_DENIED;
            }
            break;
        case FG_MODE_ASK:
            if (!haveImage || !listed) {
                deny = TRUE;
                reason = FG_REASON_ASK;
                eventFlags = FG_EVENT_FLAG_NEEDS_CONFIRMATION;
            }
            break;
        case FG_MODE_TRUSTED_ONLY:
            if (!haveImage || !listed) {
                deny = TRUE;
                reason = FG_REASON_NOT_TRUSTED;
            }
            break;
        default:
            /* Unknown mode: fail closed. */
            deny = TRUE;
            reason = FG_REASON_DENY_ALL;
            break;
        }
    }
    ExReleasePushLockShared(&g_RuleLock);

    res.Decision = deny ? FG_DECISION_DENY : FG_DECISION_ALLOW;
    res.Reason = reason;
    res.RuleId = ruleId;
    res.Flags = eventFlags;

    FgRecordEvent(Operation, RequestedMask, &res, TargetPath, imagePath, ProcessId, ThreadId);

    if (imageAllocated && imagePath != NULL) {
        ExFreePool(imagePath);
    }
    return res;
}

/*
 * v5: a rename moves the source directory together with everything below it.
 * If the source is a strict ancestor of a path protected by an enabled rule
 * that covers FG_ACCESS_RENAME, allowing the rename would move the protected
 * object to a new path where the rule no longer matches it. Such a rename is
 * denied regardless of the rule mode, process lists or exceptions; the
 * protected path itself is already evaluated by FgEvaluateAccess.
 */
FG_EVAL_RESULT FgEvaluateProtectedRename(
    _In_ PUNICODE_STRING SourcePath,
    _In_ PEPROCESS Requestor,
    _In_ ULONG ProcessId,
    _In_ ULONG ThreadId)
{
    FG_EVAL_RESULT res;
    PUNICODE_STRING imagePath = NULL;
    BOOLEAN haveImage;
    ULONG i, j;
    ULONG bestLen = 0;
    ULONG bestRuleId = 0;

    res.Decision = FG_DECISION_ALLOW;
    res.Reason = FG_REASON_NONE;
    res.RuleId = 0;
    res.Flags = 0;

    if (SourcePath == NULL || SourcePath->Buffer == NULL || SourcePath->Length == 0 ||
        g_Enabled == 0) {
        return res;
    }

    ExAcquirePushLockShared(&g_RuleLock);
    if (g_RuleCount == 0) {
        ExReleasePushLockShared(&g_RuleLock);
        return res;
    }
    for (i = 0; i < FG_MAX_RULES; i++) {
        FG_RULE_ENTRY *rule = &g_Rules[i];
        if (!rule->Used || (rule->Flags & FG_RULE_FLAG_ENABLED) == 0 ||
            (rule->AccessMask & FG_ACCESS_RENAME) == 0) {
            continue;
        }
        for (j = 0; j < rule->PathCount && j < FG_MAX_RULE_PATHS; j++) {
            UNICODE_STRING *p = &rule->Paths[j];
            if (p->Buffer == NULL || p->Length == 0) {
                continue;
            }
            if (FgPathIsStrictAncestor(SourcePath, p) &&
                (bestRuleId == 0 || p->Length > bestLen)) {
                bestLen = p->Length;
                bestRuleId = rule->Id;
            }
        }
    }
    ExReleasePushLockShared(&g_RuleLock);

    if (bestRuleId == 0) {
        return res;
    }

    haveImage = FgGetProcessImagePath(Requestor, &imagePath);
    /* Same self-pass as in FgEvaluateAccess: FileGuard's own processes may
     * rename/move protected trees. */
    if (haveImage && FgIsSelfProcess(imagePath)) {
        if (imagePath != NULL) {
            ExFreePool(imagePath);
        }
        return res;
    }

    res.Decision = FG_DECISION_DENY;
    res.Reason = FG_REASON_PROTECTED_ANCESTOR;
    res.RuleId = bestRuleId;

    FgRecordEvent(FG_OP_SET_INFO, FG_ACCESS_RENAME, &res, SourcePath,
                  haveImage ? imagePath : NULL, ProcessId, ThreadId);
    if (haveImage && imagePath != NULL) {
        ExFreePool(imagePath);
    }
    return res;
}

NTSTATUS FgSetRule(_In_ const FG_SET_RULE *Req)
{
    ULONG i;
    ULONG len;
    PWSTR bufs[FG_MAX_RULE_PATHS];
    ULONG lens[FG_MAX_RULE_PATHS];
    FG_RULE_ENTRY *slot = NULL;
    BOOLEAN replacing = FALSE;
    NTSTATUS status = STATUS_SUCCESS;

    RtlZeroMemory(bufs, sizeof(bufs));
    RtlZeroMemory(lens, sizeof(lens));

    if (Req->Hdr.Size < sizeof(FG_SET_RULE) || Req->RuleId == 0 ||
        Req->Mode < FG_MODE_DENY_ALL || Req->Mode > FG_MODE_TRUSTED_ONLY ||
        Req->PathCount == 0 || Req->PathCount > FG_MAX_RULE_PATHS) {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < Req->PathCount; i++) {
        len = 0;
        while (len < FG_MAX_PATH && Req->Paths[i][len] != L'\0') {
            len++;
        }
        if (len == 0 || len >= FG_MAX_PATH) {
            status = STATUS_INVALID_PARAMETER;
            goto fail;
        }
        bufs[i] = FgAllocCopy(Req->Paths[i], len);
        if (bufs[i] == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto fail;
        }
        lens[i] = len;
    }

    ExAcquirePushLockExclusive(&g_RuleLock);
    for (i = 0; i < FG_MAX_RULES; i++) {
        if (g_Rules[i].Used && g_Rules[i].Id == Req->RuleId) {
            slot = &g_Rules[i];
            replacing = TRUE;
            break;
        }
    }
    if (slot == NULL) {
        for (i = 0; i < FG_MAX_RULES; i++) {
            if (!g_Rules[i].Used) {
                slot = &g_Rules[i];
                break;
            }
        }
    }
    if (slot == NULL) {
        ExReleasePushLockExclusive(&g_RuleLock);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }

    if (replacing) {
        FgClearRuleLocked(slot);
    } else {
        RtlZeroMemory(slot, sizeof(*slot));
        g_RuleCount++;
    }
    slot->Used = TRUE;
    slot->Id = Req->RuleId;
    slot->Mode = Req->Mode;
    slot->AccessMask = Req->AccessMask & FG_ACCESS_ALL;
    slot->Flags = Req->Flags;
    slot->PathCount = Req->PathCount;
    for (i = 0; i < Req->PathCount; i++) {
        slot->Paths[i].Buffer = bufs[i];
        slot->Paths[i].Length = (USHORT)(lens[i] * sizeof(WCHAR));
        slot->Paths[i].MaximumLength = (USHORT)(lens[i] * sizeof(WCHAR));
        bufs[i] = NULL; /* ownership transferred */
    }
    ExReleasePushLockExclusive(&g_RuleLock);
    return STATUS_SUCCESS;

fail:
    for (i = 0; i < FG_MAX_RULE_PATHS; i++) {
        if (bufs[i] != NULL) {
            ExFreePool(bufs[i]);
        }
    }
    return status;
}

NTSTATUS FgDeleteRule(_In_ ULONG RuleId)
{
    ULONG i;

    ExAcquirePushLockExclusive(&g_RuleLock);
    for (i = 0; i < FG_MAX_RULES; i++) {
        if (g_Rules[i].Used && g_Rules[i].Id == RuleId) {
            FgClearRuleLocked(&g_Rules[i]);
            if (g_RuleCount > 0) {
                g_RuleCount--;
            }
        }
    }
    FgRemoveProcsForRuleLocked(RuleId);
    FgRemoveExceptionsForRuleLocked(RuleId, FALSE);
    ExReleasePushLockExclusive(&g_RuleLock);
    return STATUS_SUCCESS;
}

NTSTATUS FgAddException(_In_ const FG_ADD_EXCEPTION *Req)
{
    ULONG procLen = 0, pathLen = 0, i;
    PWSTR procBuf = NULL, pathBuf = NULL;
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    ULONG procChars, pathChars;

    if (Req->Hdr.Size < sizeof(FG_ADD_EXCEPTION) || Req->RuleId == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    while (procLen < FG_MAX_PATH && Req->Process[procLen] != L'\0') {
        procLen++;
    }
    while (pathLen < FG_MAX_PATH && Req->Path[pathLen] != L'\0') {
        pathLen++;
    }
    if (procLen == 0 || procLen >= FG_MAX_PATH || pathLen == 0 || pathLen >= FG_MAX_PATH) {
        return STATUS_INVALID_PARAMETER;
    }
    procBuf = FgAllocCopy(Req->Process, procLen);
    pathBuf = FgAllocCopy(Req->Path, pathLen);
    if (procBuf == NULL || pathBuf == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    procChars = procLen;
    pathChars = pathLen;

    ExAcquirePushLockExclusive(&g_RuleLock);
    /* Refresh an existing identical exception (case-insensitive). */
    for (i = 0; i < FG_MAX_EXCEPTIONS; i++) {
        FG_EXCEPTION_ENTRY *e = &g_Exceptions[i];
        if (!e->Used || e->RuleId != Req->RuleId) {
            continue;
        }
        if (e->Process.Buffer != NULL && e->Process.Length == procChars * sizeof(WCHAR) &&
            e->Path.Buffer != NULL && e->Path.Length == pathChars * sizeof(WCHAR)) {
            ULONG k;
            BOOLEAN eqP = TRUE, eqT = TRUE;
            for (k = 0; k < procChars; k++) {
                if (!FgCharEqualCI(e->Process.Buffer[k], procBuf[k])) {
                    eqP = FALSE;
                    break;
                }
            }
            if (eqP) {
                for (k = 0; k < pathChars; k++) {
                    if (!FgCharEqualCI(e->Path.Buffer[k], pathBuf[k])) {
                        eqT = FALSE;
                        break;
                    }
                }
            }
            if (eqP && eqT) {
                ExReleasePushLockExclusive(&g_RuleLock);
                status = STATUS_SUCCESS;
                goto fail;
            }
        }
    }
    if (g_ExceptionCount >= FG_MAX_EXCEPTIONS) {
        ExReleasePushLockExclusive(&g_RuleLock);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    for (i = 0; i < FG_MAX_EXCEPTIONS; i++) {
        FG_EXCEPTION_ENTRY *e = &g_Exceptions[i];
        if (!e->Used) {
            e->Used = TRUE;
            e->RuleId = Req->RuleId;
            e->Process.Buffer = procBuf;
            e->Process.Length = (USHORT)(procChars * sizeof(WCHAR));
            e->Process.MaximumLength = (USHORT)(procChars * sizeof(WCHAR));
            e->Path.Buffer = pathBuf;
            e->Path.Length = (USHORT)(pathChars * sizeof(WCHAR));
            e->Path.MaximumLength = (USHORT)(pathChars * sizeof(WCHAR));
            procBuf = NULL;
            pathBuf = NULL;
            g_ExceptionCount++;
            status = STATUS_SUCCESS;
            break;
        }
    }
    ExReleasePushLockExclusive(&g_RuleLock);
    return status;

fail:
    if (procBuf != NULL) {
        ExFreePool(procBuf);
    }
    if (pathBuf != NULL) {
        ExFreePool(pathBuf);
    }
    return status;
}

VOID FgClearExceptions(_In_ ULONG RuleId)
{
    ExAcquirePushLockExclusive(&g_RuleLock);
    FgRemoveExceptionsForRuleLocked(RuleId, RuleId == 0);
    ExReleasePushLockExclusive(&g_RuleLock);
}

VOID FgClearAll(VOID)
{
    ULONG i;

    ExAcquirePushLockExclusive(&g_RuleLock);
    for (i = 0; i < FG_MAX_RULES; i++) {
        if (g_Rules[i].Used) {
            FgClearRuleLocked(&g_Rules[i]);
        }
    }
    for (i = 0; i < FG_MAX_PROCS; i++) {
        if (g_Procs[i].Used) {
            FgFreeUnicode(&g_Procs[i].ImagePath);
            RtlZeroMemory(&g_Procs[i], sizeof(g_Procs[i]));
        }
    }
    FgRemoveExceptionsForRuleLocked(0, TRUE);
    g_RuleCount = 0;
    g_ProcCount = 0;
    ExReleasePushLockExclusive(&g_RuleLock);
}

/* Replaces the process list of a rule. Deny = FALSE loads the normal process
 * list, Deny = TRUE loads the explicit deny list. */
static NTSTATUS FgSetProcsInternal(_In_ const FG_SET_PROCS *Req, BOOLEAN Deny)
{
    ULONG i, len, existing = 0, freeSlots;
    PWSTR bufs[FG_MAX_PROC_PATHS];
    ULONG lens[FG_MAX_PROC_PATHS];
    NTSTATUS status = STATUS_SUCCESS;

    RtlZeroMemory(bufs, sizeof(bufs));
    RtlZeroMemory(lens, sizeof(lens));

    if (Req->Hdr.Size < sizeof(FG_SET_PROCS) || Req->ProcCount > FG_MAX_PROC_PATHS) {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < Req->ProcCount; i++) {
        len = 0;
        while (len < FG_MAX_PATH && Req->Procs[i][len] != L'\0') {
            len++;
        }
        if (len == 0) {
            continue; /* allow empty slots */
        }
        if (len >= FG_MAX_PATH) {
            status = STATUS_INVALID_PARAMETER;
            goto fail;
        }
        bufs[i] = FgAllocCopy(Req->Procs[i], len);
        if (bufs[i] == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto fail;
        }
        lens[i] = len;
    }

    ExAcquirePushLockExclusive(&g_RuleLock);
    for (i = 0; i < FG_MAX_PROCS; i++) {
        if (g_Procs[i].Used && g_Procs[i].RuleId == Req->RuleId && g_Procs[i].Deny == Deny) {
            existing++;
        }
    }
    freeSlots = (FG_MAX_PROCS - g_ProcCount) + existing;
    if (Req->ProcCount > freeSlots) {
        ExReleasePushLockExclusive(&g_RuleLock);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    /* Remove only the entries of the same kind for this rule. */
    for (i = 0; i < FG_MAX_PROCS; i++) {
        if (g_Procs[i].Used && g_Procs[i].RuleId == Req->RuleId && g_Procs[i].Deny == Deny) {
            FgFreeUnicode(&g_Procs[i].ImagePath);
            RtlZeroMemory(&g_Procs[i], sizeof(g_Procs[i]));
            if (g_ProcCount > 0) {
                g_ProcCount--;
            }
        }
    }
    for (i = 0; i < Req->ProcCount; i++) {
        ULONG j;
        if (bufs[i] == NULL) {
            continue;
        }
        for (j = 0; j < FG_MAX_PROCS; j++) {
            if (!g_Procs[j].Used) {
                g_Procs[j].Used = TRUE;
                g_Procs[j].Deny = Deny;
                g_Procs[j].RuleId = Req->RuleId;
                g_Procs[j].ImagePath.Buffer = bufs[i];
                g_Procs[j].ImagePath.Length = (USHORT)(lens[i] * sizeof(WCHAR));
                g_Procs[j].ImagePath.MaximumLength = (USHORT)(lens[i] * sizeof(WCHAR));
                bufs[i] = NULL;
                g_ProcCount++;
                break;
            }
        }
    }
    ExReleasePushLockExclusive(&g_RuleLock);
    return STATUS_SUCCESS;

fail:
    for (i = 0; i < FG_MAX_PROC_PATHS; i++) {
        if (bufs[i] != NULL) {
            ExFreePool(bufs[i]);
        }
    }
    return status;
}

NTSTATUS FgSetRuleProcs(_In_ const FG_SET_PROCS *Req)
{
    return FgSetProcsInternal(Req, FALSE);
}

NTSTATUS FgSetRuleDenyProcs(_In_ const FG_SET_DENY_PROCS *Req)
{
    return FgSetProcsInternal((const FG_SET_PROCS *)Req, TRUE);
}

static VOID FgFillCommonStatsLocked(_Out_ FG_REPLY *Reply)
{
    Reply->AbiVersion = FG_ABI_VERSION;
    Reply->Enabled = (g_Enabled != 0) ? 1u : 0u;
    Reply->RuleCount = g_RuleCount;
    Reply->ProcCount = g_ProcCount;
    Reply->DroppedEvents = g_DroppedEvents;
    Reply->TotalAllowed = g_TotalAllowed;
    Reply->TotalBlocked = g_TotalBlocked;
    Reply->EventsPending = g_EventHead - g_EventTail;
}

VOID FgFillStats(_Out_ FG_REPLY *Reply)
{
    ExAcquirePushLockShared(&g_RuleLock);
    Reply->Enabled = (g_Enabled != 0) ? 1u : 0u;
    Reply->RuleCount = g_RuleCount;
    Reply->ProcCount = g_ProcCount;
    ExReleasePushLockShared(&g_RuleLock);

    ExAcquirePushLockShared(&g_EventLock);
    Reply->AbiVersion = FG_ABI_VERSION;
    Reply->DroppedEvents = g_DroppedEvents;
    Reply->TotalAllowed = g_TotalAllowed;
    Reply->TotalBlocked = g_TotalBlocked;
    Reply->EventsPending = g_EventHead - g_EventTail;
    ExReleasePushLockShared(&g_EventLock);
}

VOID FgCopyEvents(_Out_ FG_REPLY *Reply, _Out_writes_bytes_(OutLen) PVOID OutBuf, _In_ ULONG OutLen)
{
    ULONG capacity = 0;
    ULONG count = 0;
    PFG_EVENT outEvents;

    if (OutLen > sizeof(FG_REPLY)) {
        capacity = (OutLen - (ULONG)sizeof(FG_REPLY)) / (ULONG)sizeof(FG_EVENT);
    }
    outEvents = (PFG_EVENT)((PUCHAR)OutBuf + sizeof(FG_REPLY));

    ExAcquirePushLockExclusive(&g_EventLock);
    while (g_EventTail != g_EventHead && count < capacity) {
        RtlCopyMemory(
            &outEvents[count],
            &g_EventRing[g_EventTail % FG_EVENT_RING_SIZE],
            sizeof(FG_EVENT));
        g_EventTail++;
        count++;
    }
    Reply->EventCount = count;
    Reply->EventsPending = g_EventHead - g_EventTail;
    Reply->DroppedEvents = g_DroppedEvents;
    Reply->TotalAllowed = g_TotalAllowed;
    Reply->TotalBlocked = g_TotalBlocked;
    ExReleasePushLockExclusive(&g_EventLock);

    ExAcquirePushLockShared(&g_RuleLock);
    Reply->Enabled = (g_Enabled != 0) ? 1u : 0u;
    Reply->RuleCount = g_RuleCount;
    Reply->ProcCount = g_ProcCount;
    ExReleasePushLockShared(&g_RuleLock);
}
