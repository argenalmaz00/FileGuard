/*
 * FileGuard driver <-> service ABI (v5).
 * v2: FG_EVENT carries the acting user's binary SID (subject context at the
 * time of the request).
 * v3: per-rule explicit deny list (FG_CMD_SET_DENY_PROCS). A process on the
 * deny list of the winning rule is always denied with PROCESS_DENIED,
 * regardless of the rule mode (explicit deny overrides allow / ask modes).
 * v4: per-object exceptions (FG_CMD_ADD_EXCEPTION / FG_CMD_CLEAR_EXCEPTIONS).
 * A matching (rule, process, path) exception allows the request regardless
 * of the rule's process lists and mode (including deny-all; the explicit
 * deny list still wins).
 * v5: protection against moving protected paths by renaming an ancestor
 * directory: FG_REASON_PROTECTED_ANCESTOR.
 * Behaviour notes (no ABI change): FG_ACCESS_READ covers FG_ACCESS_LIST_DIR
 * when matching a rule, so a read-only rule also blocks directory listing.
 * Keep in sync with crates/fileguard-protocol/src/abi.rs
 */
#ifndef FG_ABI_H
#define FG_ABI_H

#define FG_ABI_VERSION          5
#define FG_MAX_PATH             520
#define FG_MAX_SID              68   /* SECURITY_MAX_SID_SIZE */
#define FG_MAX_RULE_PATHS       8
#define FG_MAX_PROC_PATHS       16
#define FG_EVENT_RING_SIZE      512
#define FG_MAX_RULES            256
#define FG_MAX_PROCS            2048
#define FG_MAX_EXCEPTIONS       512

/* Commands (user -> kernel via FilterSendMessage) */
#define FG_CMD_PING             1
#define FG_CMD_SET_ENABLED      2
#define FG_CMD_CLEAR_ALL        3
#define FG_CMD_SET_RULE         4
#define FG_CMD_DEL_RULE         5
#define FG_CMD_SET_RULE_PROCS   6
#define FG_CMD_SET_DENY_PROCS   7
#define FG_CMD_CLEAR_EXCEPTIONS 8
#define FG_CMD_ADD_EXCEPTION    9
#define FG_CMD_GET_EVENTS       64
#define FG_CMD_GET_STATS        65

/* Rule modes */
#define FG_MODE_DENY_ALL        1
#define FG_MODE_ALLOW_LISTED    2
#define FG_MODE_DENY_LISTED     3
#define FG_MODE_ASK             4
#define FG_MODE_TRUSTED_ONLY    5

/* Access mask bits (operation scope of a rule) */
#define FG_ACCESS_READ          0x00000001u
#define FG_ACCESS_WRITE         0x00000002u
#define FG_ACCESS_DELETE        0x00000004u
#define FG_ACCESS_RENAME        0x00000008u
#define FG_ACCESS_CREATE        0x00000010u
#define FG_ACCESS_SET_ATTR      0x00000020u
#define FG_ACCESS_LIST_DIR      0x00000040u
#define FG_ACCESS_ALL           0x0000007Fu

/* Rule flags */
#define FG_RULE_FLAG_ENABLED    0x00000001u
#define FG_RULE_FLAG_RECURSIVE  0x00000002u

/* Decisions */
#define FG_DECISION_ALLOW       0u
#define FG_DECISION_DENY        1u

/* Deny/allow reasons */
#define FG_REASON_NONE          0u
#define FG_REASON_DENY_ALL      1u
#define FG_REASON_NOT_LISTED    2u
#define FG_REASON_PROCESS_DENIED 3u
#define FG_REASON_ASK           4u
#define FG_REASON_NOT_TRUSTED   5u
/* The renamed directory is a protected object or a strict ancestor of one. */
#define FG_REASON_PROTECTED_ANCESTOR 6u

/* Event flags */
#define FG_EVENT_FLAG_NEEDS_CONFIRMATION 0x00000001u

/* Operation kinds (hook origin) */
#define FG_OP_CREATE            1u
#define FG_OP_READ              2u
#define FG_OP_WRITE             3u
#define FG_OP_SET_INFO          4u
#define FG_OP_DIR_CTRL          5u

/* Fixed-size structures shared with user mode. All fields little-endian x64. */

typedef struct _FG_HEADER {
    unsigned int Size;
    unsigned int Command;
} FG_HEADER, *PFG_HEADER;

typedef struct _FG_SET_RULE {
    FG_HEADER Hdr;
    unsigned int RuleId;
    unsigned int Mode;
    unsigned int AccessMask;
    unsigned int Flags;
    unsigned int PathCount;
    unsigned int Reserved;
    unsigned short Paths[FG_MAX_RULE_PATHS][FG_MAX_PATH];
} FG_SET_RULE, *PFG_SET_RULE;

typedef struct _FG_SET_PROCS {
    FG_HEADER Hdr;
    unsigned int RuleId;
    unsigned int ProcCount;
    unsigned short Procs[FG_MAX_PROC_PATHS][FG_MAX_PATH];
} FG_SET_PROCS, *PFG_SET_PROCS;

/* Explicit deny list of a rule (replaces the previous deny list of RuleId).
 * Same layout as FG_SET_PROCS, separate command. */
typedef struct _FG_SET_DENY_PROCS {
    FG_HEADER Hdr;
    unsigned int RuleId;
    unsigned int ProcCount;
    unsigned short Procs[FG_MAX_PROC_PATHS][FG_MAX_PATH];
} FG_SET_DENY_PROCS, *PFG_SET_DENY_PROCS;

/* v4: per-object exception for a rule. Clears exceptions of a rule
 * (RuleId != 0) or all exceptions (RuleId == 0). */
typedef struct _FG_CLEAR_EXCEPTIONS {
    FG_HEADER Hdr;
    unsigned int RuleId;
} FG_CLEAR_EXCEPTIONS, *PFG_CLEAR_EXCEPTIONS;

/* v4: add (or refresh) one exception: the process may access Path under
 * RuleId even if the rule's process lists / mode would deny it. */
typedef struct _FG_ADD_EXCEPTION {
    FG_HEADER Hdr;
    unsigned int RuleId;
    unsigned int Reserved;
    unsigned short Process[FG_MAX_PATH];
    unsigned short Path[FG_MAX_PATH];
} FG_ADD_EXCEPTION, *PFG_ADD_EXCEPTION;
typedef struct _FG_DEL_RULE {
    FG_HEADER Hdr;
    unsigned int RuleId;
} FG_DEL_RULE, *PFG_DEL_RULE;

typedef struct _FG_SET_ENABLED {
    FG_HEADER Hdr;
    unsigned int Enabled;
} FG_SET_ENABLED, *PFG_SET_ENABLED;

typedef struct _FG_GET_EVENTS {
    FG_HEADER Hdr;
    unsigned int MaxEvents;
} FG_GET_EVENTS, *PFG_GET_EVENTS;

typedef struct _FG_EVENT {
    long long Timestamp;          /* KeQuerySystemTime, UTC 100ns since 1601 */
    unsigned int ProcessId;
    unsigned int ThreadId;
    unsigned int Operation;
    unsigned int AccessMask;
    unsigned int Decision;
    unsigned int Reason;
    unsigned int RuleId;
    unsigned int Flags;
    unsigned int PathChars;       /* Target path, chars without NUL */
    unsigned int ProcChars;       /* Process image, chars without NUL */
    unsigned short Path[FG_MAX_PATH];
    unsigned short ProcessImage[FG_MAX_PATH];
    unsigned int UserSidLength;   /* Acting user SID length in bytes (0 = unknown) */
    unsigned char UserSid[FG_MAX_SID];
} FG_EVENT, *PFG_EVENT;

typedef struct _FG_REPLY {
    unsigned int Size;
    unsigned int Status;          /* NTSTATUS */
    unsigned int AbiVersion;
    unsigned int Enabled;
    unsigned int RuleCount;
    unsigned int ProcCount;
    unsigned int EventCount;      /* events returned in this reply */
    unsigned int DroppedEvents;
    unsigned long long TotalAllowed;
    unsigned long long TotalBlocked;
    unsigned int EventsPending;
    unsigned int Reserved;
} FG_REPLY, *PFG_REPLY;

#endif /* FG_ABI_H */
