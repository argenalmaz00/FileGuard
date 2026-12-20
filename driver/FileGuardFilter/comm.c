/*
 * FileGuard MiniFilter - user-mode communication port.
 *
 * Only SYSTEM / Administrators can open the port (DACL). A single client
 * (the FileGuard service) is accepted; the kernel callbacks never wait for
 * user mode - commands are handled synchronously inside FilterSendMessage.
 */
#include "fg.h"

#define FG_CONNECT_MAGIC 0x46545054u /* 'FTPT' - service identity marker */

static PFLT_PORT g_ServerPort;
static PFLT_PORT g_ClientPort;
static EX_PUSH_LOCK g_CommLock;
static UCHAR g_AclBuffer[64];

static NTSTATUS FgConnectNotify(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie)
{
    ULONG magic = 0;

    UNREFERENCED_PARAMETER(ServerPortCookie);
    *ConnectionPortCookie = NULL;

    if (ConnectionContext == NULL || SizeOfContext != sizeof(ULONG)) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(&magic, ConnectionContext, sizeof(ULONG));
    if (magic != FG_CONNECT_MAGIC) {
        return STATUS_ACCESS_DENIED;
    }

    ExAcquirePushLockExclusive(&g_CommLock);
    if (g_ClientPort != NULL) {
        ExReleasePushLockExclusive(&g_CommLock);
        return STATUS_ACCESS_DENIED;
    }
    g_ClientPort = ClientPort;
    ExReleasePushLockExclusive(&g_CommLock);
    return STATUS_SUCCESS;
}

static VOID FgDisconnectNotify(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    ExAcquirePushLockExclusive(&g_CommLock);
    g_ClientPort = NULL;
    ExReleasePushLockExclusive(&g_CommLock);
}

static NTSTATUS FgMessageNotify(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength)
{
    const FG_HEADER *hdr;
    PFG_REPLY reply;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG command;

    UNREFERENCED_PARAMETER(PortCookie);
    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL || InputBufferLength < sizeof(FG_HEADER) ||
        OutputBuffer == NULL || OutputBufferLength < sizeof(FG_REPLY)) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(OutputBuffer, OutputBufferLength);
    reply = (PFG_REPLY)OutputBuffer;
    reply->Size = sizeof(FG_REPLY);
    *ReturnOutputBufferLength = sizeof(FG_REPLY);

    hdr = (const FG_HEADER *)InputBuffer;
    if (hdr->Size < sizeof(FG_HEADER) || hdr->Size > InputBufferLength) {
        reply->Status = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    command = hdr->Command;

    switch (command) {
    case FG_CMD_PING:
    case FG_CMD_GET_STATS:
        FgFillStats(reply);
        break;

    case FG_CMD_SET_ENABLED:
        if (hdr->Size < sizeof(FG_SET_ENABLED)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        FgSetEnabled(((const FG_SET_ENABLED *)InputBuffer)->Enabled != 0);
        FgFillStats(reply);
        break;

    case FG_CMD_CLEAR_ALL:
        FgClearAll();
        FgFillStats(reply);
        break;

    case FG_CMD_SET_RULE:
        if (hdr->Size < sizeof(FG_SET_RULE)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = FgSetRule((const FG_SET_RULE *)InputBuffer);
        FgFillStats(reply);
        break;

    case FG_CMD_DEL_RULE:
        if (hdr->Size < sizeof(FG_DEL_RULE)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = FgDeleteRule(((const FG_DEL_RULE *)InputBuffer)->RuleId);
        FgFillStats(reply);
        break;

    case FG_CMD_SET_RULE_PROCS:
        if (hdr->Size < sizeof(FG_SET_PROCS)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = FgSetRuleProcs((const FG_SET_PROCS *)InputBuffer);
        FgFillStats(reply);
        break;

    case FG_CMD_SET_DENY_PROCS:
        if (hdr->Size < sizeof(FG_SET_DENY_PROCS)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = FgSetRuleDenyProcs((const FG_SET_DENY_PROCS *)InputBuffer);
        FgFillStats(reply);
        break;

    case FG_CMD_CLEAR_EXCEPTIONS:
        if (hdr->Size < sizeof(FG_CLEAR_EXCEPTIONS)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        FgClearExceptions(((const FG_CLEAR_EXCEPTIONS *)InputBuffer)->RuleId);
        FgFillStats(reply);
        break;

    case FG_CMD_ADD_EXCEPTION:
        if (hdr->Size < sizeof(FG_ADD_EXCEPTION)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = FgAddException((const FG_ADD_EXCEPTION *)InputBuffer);
        FgFillStats(reply);
        break;

    case FG_CMD_GET_EVENTS:
        if (hdr->Size < sizeof(FG_GET_EVENTS)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        {
            ULONG maxEvents = ((const FG_GET_EVENTS *)InputBuffer)->MaxEvents;
            ULONG capacity = (OutputBufferLength - (ULONG)sizeof(FG_REPLY)) / (ULONG)sizeof(FG_EVENT);
            if (maxEvents == 0 || maxEvents < capacity) {
                capacity = maxEvents;
            }
            FgCopyEvents(reply, OutputBuffer, (ULONG)sizeof(FG_REPLY) + capacity * (ULONG)sizeof(FG_EVENT));
            *ReturnOutputBufferLength = (ULONG)sizeof(FG_REPLY) + reply->EventCount * (ULONG)sizeof(FG_EVENT);
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    reply->Status = (ULONG)status;
    return STATUS_SUCCESS;
}

NTSTATUS FgCreateCommPort(VOID)
{
    UNICODE_STRING portName;
    OBJECT_ATTRIBUTES oa;
    SECURITY_DESCRIPTOR sd;
    NTSTATUS status;
    PACL aclPtr = (PACL)g_AclBuffer;

    ExInitializePushLock(&g_CommLock);
    g_ClientPort = NULL;

    status = RtlCreateSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = RtlCreateAcl(aclPtr, sizeof(g_AclBuffer), ACL_REVISION);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = RtlAddAccessAllowedAce(aclPtr, ACL_REVISION, FILE_ALL_ACCESS, SeExports->SeLocalSystemSid);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = RtlAddAccessAllowedAce(aclPtr, ACL_REVISION, FILE_ALL_ACCESS, SeExports->SeAliasAdminsSid);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = RtlSetDaclSecurityDescriptor(&sd, TRUE, aclPtr, FALSE);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&portName, L"\\FileGuardFilterPort");
    InitializeObjectAttributes(&oa, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, &sd);

    status = FltCreateCommunicationPort(
        g_FilterHandle,
        &g_ServerPort,
        &oa,
        NULL,
        FgConnectNotify,
        FgDisconnectNotify,
        FgMessageNotify,
        1);
    if (!NT_SUCCESS(status)) {
        g_ServerPort = NULL;
    }
    return status;
}

VOID FgCloseCommPort(VOID)
{
    PFLT_PORT client;

    if (g_ServerPort == NULL) {
        return;
    }
    ExAcquirePushLockExclusive(&g_CommLock);
    client = g_ClientPort;
    g_ClientPort = NULL;
    ExReleasePushLockExclusive(&g_CommLock);

    if (client != NULL) {
        FltCloseClientPort(g_FilterHandle, &client);
    }
    FltCloseCommunicationPort(g_ServerPort);
    g_ServerPort = NULL;
}
