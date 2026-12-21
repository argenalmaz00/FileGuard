/*
 * FileGuard MiniFilter - internal declarations shared by driver sources.
 */
#ifndef FG_H
#define FG_H

#pragma warning(push)
#pragma warning(disable:4201)
#include <fltKernel.h>
#include <ntstrsafe.h>
#pragma warning(pop)

#include "fg_abi.h"

#define FG_TAG 'GFgF'   /* pool tag 'FGgF' */

extern PFLT_FILTER g_FilterHandle;

/* policy.c */
NTSTATUS FgInitPolicy(VOID);
VOID FgCleanupPolicy(VOID);
BOOLEAN FgIsActive(VOID);

typedef struct _FG_EVAL_RESULT {
    ULONG Decision;
    ULONG Reason;
    ULONG RuleId;
    ULONG Flags;
} FG_EVAL_RESULT;

FG_EVAL_RESULT FgEvaluateAccess(
    _In_ PUNICODE_STRING TargetPath,
    _In_ ULONG RequestedMask,
    _In_ ULONG Operation,
    _In_ PEPROCESS Requestor,
    _In_ ULONG ProcessId,
    _In_ ULONG ThreadId);

/* v5: denies renaming a directory that is itself a protected path or a
 * strict ancestor of a protected path of an enabled rule covering RENAME. */
FG_EVAL_RESULT FgEvaluateProtectedRename(
    _In_ PUNICODE_STRING SourcePath,
    _In_ PEPROCESS Requestor,
    _In_ ULONG ProcessId,
    _In_ ULONG ThreadId);

NTSTATUS FgSetRule(_In_ const FG_SET_RULE *Req);
NTSTATUS FgDeleteRule(_In_ ULONG RuleId);
NTSTATUS FgSetRuleProcs(_In_ const FG_SET_PROCS *Req);
NTSTATUS FgSetRuleDenyProcs(_In_ const FG_SET_DENY_PROCS *Req);
NTSTATUS FgAddException(_In_ const FG_ADD_EXCEPTION *Req);
VOID FgClearExceptions(_In_ ULONG RuleId);
VOID FgClearAll(VOID);
VOID FgSetEnabled(_In_ BOOLEAN Enabled);
VOID FgFillStats(_Out_ FG_REPLY *Reply);
VOID FgCopyEvents(_Out_ FG_REPLY *Reply, _Out_writes_bytes_(OutLen) PVOID OutBuf, _In_ ULONG OutLen);

/* comm.c */
NTSTATUS FgCreateCommPort(VOID);
VOID FgCloseCommPort(VOID);

/* FileGuardFilter.c */
BOOLEAN FgGetProcessImagePath(_In_ PEPROCESS Process, _Outptr_ PUNICODE_STRING *ImagePath);

#endif /* FG_H */
