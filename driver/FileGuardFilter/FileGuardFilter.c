/*
 * FileGuard MiniFilter - entry point and pre-operation callbacks.
 *
 * Design rules:
 *  - Callbacks never wait for user mode and never perform file I/O.
 *  - Paging I/O, the Idle process and kernel requests without a requestor
 *    are never touched, so the OS keeps running under a default-deny rule.
 *    Non-paging kernel requests (SMB server, kernel components) ARE
 *    evaluated so network/UNC access cannot bypass protection.
 *  - Every decision is taken from the in-kernel rule table; the user-mode
 *    service only pushes rules and drains the event ring.
 */
#include "fg.h"

PFLT_FILTER g_FilterHandle = NULL;

static FLT_PREOP_CALLBACK_STATUS FgPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

static FLT_PREOP_CALLBACK_STATUS FgPreReadWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

static FLT_PREOP_CALLBACK_STATUS FgPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

static FLT_PREOP_CALLBACK_STATUS FgPreDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

/* Not declared by the kernel headers (user-mode ntdll concepts). */
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif
NTSYSAPI NTSTATUS NTAPI ZwQueryInformationProcess(
    _In_ HANDLE ProcessHandle,
    _In_ PROCESSINFOCLASS ProcessInformationClass,
    _Out_writes_bytes_(ProcessInformationLength) PVOID ProcessInformation,
    _In_ ULONG ProcessInformationLength,
    _Out_opt_ PULONG ReturnLength);

/*
 * Resolves the full image path of a user-mode requestor process.
 *
 * SeLocateProcessImageName proved unreliable for arbitrary requestors here
 * (it returned failure and left every event without a process name), so the
 * image path is queried through the process object instead:
 *   ObOpenObjectByPointer(KernelMode) -> ZwQueryInformationProcess(
 *   ProcessImageFileName). This requires PASSIVE_LEVEL, which the callers
 *   already guarantee (IRQL is checked before any evaluation), and performs
 *   no file-system I/O.
 *
 * On success *ImagePath receives one pool block: UNICODE_STRING header
 * followed by the wide string; the caller frees it with ExFreePool(*ImagePath).
 */
BOOLEAN FgGetProcessImagePath(_In_ PEPROCESS Process, _Outptr_ PUNICODE_STRING *ImagePath)
{
    HANDLE handle = NULL;
    NTSTATUS status;
    ULONG size = 0;
    ULONG allocSize;
    PUCHAR buffer;
    PUNICODE_STRING name;

    *ImagePath = NULL;
    if (Process == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    status = ObOpenObjectByPointer(
        Process,
        OBJ_KERNEL_HANDLE,
        NULL,
        PROCESS_QUERY_LIMITED_INFORMATION,
        *PsProcessType,
        KernelMode,
        &handle);
    if (!NT_SUCCESS(status) || handle == NULL) {
        return FALSE;
    }

    status = ZwQueryInformationProcess(handle, ProcessImageFileName, NULL, 0, &size);
    if ((status != STATUS_INFO_LENGTH_MISMATCH && !NT_SUCCESS(status)) ||
        size < sizeof(UNICODE_STRING)) {
        ZwClose(handle);
        return FALSE;
    }

    allocSize = size + sizeof(WCHAR) * 2;
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, allocSize, FG_TAG);
    if (buffer == NULL) {
        ZwClose(handle);
        return FALSE;
    }
    status = ZwQueryInformationProcess(handle, ProcessImageFileName, buffer, allocSize, &size);
    ZwClose(handle);
    if (!NT_SUCCESS(status)) {
        ExFreePool(buffer);
        return FALSE;
    }
    name = (PUNICODE_STRING)buffer;
    if (name->Buffer == NULL || name->Length == 0) {
        ExFreePool(buffer);
        return FALSE;
    }
    *ImagePath = name;
    return TRUE;
}

static BOOLEAN FgGetFilePath(
    _In_ PFLT_CALLBACK_DATA Data,
    _Outptr_ PFLT_FILE_NAME_INFORMATION *OutInfo)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION info = NULL;

    *OutInfo = NULL;
    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
    if (!NT_SUCCESS(status)) {
        status = FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
        if (!NT_SUCCESS(status)) {
            return FALSE;
        }
    }
    status = FltParseFileNameInformation(info);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(info);
        return FALSE;
    }
    *OutInfo = info;
    return TRUE;
}

static FLT_PREOP_CALLBACK_STATUS FgDecideAndComplete(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PUNICODE_STRING TargetPath,
    _In_ ULONG Mask,
    _In_ ULONG Operation)
{
    PEPROCESS proc;
    ULONG pid;
    FG_EVAL_RESULT res;

    proc = FltGetRequestorProcess(Data);
    if (proc == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    pid = FltGetRequestorProcessId(Data);
    /*
     * PID 0 is the Idle process. PID 4 (System) is deliberately NOT skipped:
     * SMB server I/O runs as System and must be subject to the rules so that
     * UNC/network access cannot bypass protection.
     */
    if (pid == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    res = FgEvaluateAccess(TargetPath, Mask, Operation, proc, pid, (ULONG)(ULONG_PTR)PsGetCurrentThreadId());
    if (res.Decision == FG_DECISION_DENY) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/*
 * Requests that bypass the policy engine entirely:
 *  - the Idle process (PID 0) and requests without a requestor process;
 *  - paging I/O (cache manager lazy writer, memory manager page faults) - it
 *    must never fail, otherwise allowed processes reading a protected file
 *    through the cache and mapped sections would break;
 *  - requests above APC_LEVEL.
 *
 * Kernel-mode requests that are NOT paging I/O (for example the SMB server,
 * srv2.sys, serving \\server\share access, or other kernel components) ARE
 * evaluated. This is what stops access through network shares/UNC paths:
 * such I/O is issued by the System process and would otherwise bypass the
 * rules. With no resolvable image the process-list modes fail closed (see
 * FgEvaluateAccess), and "deny all" always denies.
 */
static BOOLEAN FgCanInspect(_In_ PFLT_CALLBACK_DATA Data)
{
    if (!FgIsActive()) {
        return FALSE;
    }
    if (KeGetCurrentIrql() > APC_LEVEL) {
        return FALSE;
    }
    if ((Data->Iopb->IrpFlags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) != 0) {
        return FALSE;
    }
    return TRUE;
}

static FLT_PREOP_CALLBACK_STATUS FgPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ULONG desired = 0;
    ULONG options, createOptions, disposition;
    ULONG mask = 0;
    BOOLEAN readAsDir = FALSE;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FLT_PREOP_CALLBACK_STATUS ret;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (!FgCanInspect(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }
    options = Data->Iopb->Parameters.Create.Options;
    createOptions = options & 0x00FFFFFFu;
    disposition = (options >> 24) & 0xFFu;

    if (desired & (FILE_WRITE_DATA | FILE_APPEND_DATA)) {
        mask |= FG_ACCESS_WRITE;
    }
    if (desired & DELETE) {
        mask |= FG_ACCESS_DELETE;
    }
    /*
     * FILE_WRITE_ATTRIBUTES is part of GENERIC_WRITE, so every ordinary
     * write open asks for it as well. Attribute changes are therefore only
     * classified as SET_ATTR when no data write/append is requested (a pure
     * attribute open such as SetFileAttributes); actual attribute updates
     * sent through a write handle are still caught by FgPreSetInformation
     * (FileBasicInformation -> SET_ATTR).
     */
    if ((desired & FILE_WRITE_ATTRIBUTES) &&
        !(desired & (FILE_WRITE_DATA | FILE_APPEND_DATA))) {
        mask |= FG_ACCESS_SET_ATTR;
    }
    if (desired & (FILE_READ_DATA | FILE_EXECUTE)) {
        if ((createOptions & FILE_DIRECTORY_FILE) != 0) {
            readAsDir = TRUE;
        } else if (Data->Iopb->TargetFileObject != NULL) {
            BOOLEAN isDir = FALSE;
            if (NT_SUCCESS(FltIsDirectory(Data->Iopb->TargetFileObject, FltObjects->Instance, &isDir)) && isDir) {
                readAsDir = TRUE;
            }
        }
        mask |= readAsDir ? FG_ACCESS_LIST_DIR : FG_ACCESS_READ;
    }
    if (disposition == FILE_CREATE || disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE) {
        mask |= FG_ACCESS_CREATE;
        if (disposition != FILE_CREATE) {
            mask |= FG_ACCESS_WRITE;
        }
    }

    if (mask == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (!FgGetFilePath(Data, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ret = FgDecideAndComplete(Data, &nameInfo->Name, mask, FG_OP_CREATE);
    FltReleaseFileNameInformation(nameInfo);
    return ret;
}

static FLT_PREOP_CALLBACK_STATUS FgPreReadWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ULONG mask;
    ULONG operation;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FLT_PREOP_CALLBACK_STATUS ret;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!FgCanInspect(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->MajorFunction == IRP_MJ_READ) {
        mask = FG_ACCESS_READ;
        operation = FG_OP_READ;
    } else {
        mask = FG_ACCESS_WRITE;
        operation = FG_OP_WRITE;
    }
    if (!FgGetFilePath(Data, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ret = FgDecideAndComplete(Data, &nameInfo->Name, mask, operation);
    FltReleaseFileNameInformation(nameInfo);
    return ret;
}

/*
 * Resolves the destination of a rename / hard-link operation. Returns FALSE
 * when the information buffer is malformed or the name cannot be resolved.
 */
static BOOLEAN FgGetDestinationPath(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_ PFLT_FILE_NAME_INFORMATION *OutInfo)
{
    PFILE_RENAME_INFORMATION info;
    ULONG length;
    PFILE_OBJECT fileObject;
    NTSTATUS status;

    *OutInfo = NULL;
    info = (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    length = Data->Iopb->Parameters.SetFileInformation.Length;
    if (info == NULL || length < (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName)) {
        return FALSE;
    }
    if (info->FileNameLength == 0 ||
        info->FileNameLength > length - (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName)) {
        return FALSE;
    }
    fileObject = Data->Iopb->TargetFileObject != NULL ? Data->Iopb->TargetFileObject : FltObjects->FileObject;
    if (fileObject == NULL) {
        return FALSE;
    }
    status = FltGetDestinationFileNameInformation(
        FltObjects->Instance,
        fileObject,
        info->RootDirectory,
        info->FileName,
        info->FileNameLength,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        OutInfo);
    if (!NT_SUCCESS(status)) {
        *OutInfo = NULL;
        return FALSE;
    }
    status = FltParseFileNameInformation(*OutInfo);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(*OutInfo);
        *OutInfo = NULL;
        return FALSE;
    }
    return TRUE;
}

static FLT_PREOP_CALLBACK_STATUS FgDecideProtectedRename(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PUNICODE_STRING SourcePath)
{
    PEPROCESS proc;
    ULONG pid;
    FG_EVAL_RESULT res;

    proc = FltGetRequestorProcess(Data);
    if (proc == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    pid = FltGetRequestorProcessId(Data);
    if (pid == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    res = FgEvaluateProtectedRename(SourcePath, proc, pid, (ULONG)(ULONG_PTR)PsGetCurrentThreadId());
    if (res.Decision == FG_DECISION_DENY) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FgPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    FILE_INFORMATION_CLASS infoClass;
    ULONG mask = 0;
    BOOLEAN hasDestination = FALSE;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    FLT_PREOP_CALLBACK_STATUS ret = FLT_PREOP_SUCCESS_NO_CALLBACK;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (!FgCanInspect(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    switch (infoClass) {
    case FileRenameInformation:
    case FileRenameInformationEx:
    case FileRenameInformationBypassAccessCheck:
    case FileRenameInformationExBypassAccessCheck:
    case FileLinkInformation:
    case FileLinkInformationEx:
    case FileLinkInformationBypassAccessCheck:
    case FileLinkInformationExBypassAccessCheck:
        mask = FG_ACCESS_RENAME;
        hasDestination = TRUE;
        break;
    case FileDispositionInformation:
    case FileDispositionInformationEx:
        mask = FG_ACCESS_DELETE;
        break;
    case FileBasicInformation:
    case FileShortNameInformation:
        mask = FG_ACCESS_SET_ATTR;
        break;
    case FileEndOfFileInformation:
    case FileAllocationInformation:
    case FileValidDataLengthInformation:
        mask = FG_ACCESS_WRITE;
        break;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!FgGetFilePath(Data, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ret = FgDecideAndComplete(Data, &nameInfo->Name, mask, FG_OP_SET_INFO);
    if (ret == FLT_PREOP_COMPLETE) {
        goto done;
    }

    if (hasDestination) {
        /*
         * Renames and hard links must be checked against the destination as
         * well. An unresolvable destination is rejected (fail closed) so a
         * malformed buffer cannot be used to smuggle a file out of a
         * protected folder.
         */
        if (!FgGetDestinationPath(Data, FltObjects, &destInfo)) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            ret = FLT_PREOP_COMPLETE;
            goto done;
        }
        ret = FgDecideAndComplete(Data, &destInfo->Name, mask, FG_OP_SET_INFO);
        if (ret != FLT_PREOP_COMPLETE) {
            /*
             * Moving a directory also moves every protected object below
             * it: renaming an ancestor of a protected rule path is denied so
             * the protection cannot be side-stepped by moving the parent
             * folder to a different path.
             */
            ret = FgDecideProtectedRename(Data, &nameInfo->Name);
        }
    }

done:
    if (destInfo != NULL) {
        FltReleaseFileNameInformation(destInfo);
    }
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }
    return ret;
}

static FLT_PREOP_CALLBACK_STATUS FgPreDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FLT_PREOP_CALLBACK_STATUS ret;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!FgCanInspect(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (!FgGetFilePath(Data, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ret = FgDecideAndComplete(Data, &nameInfo->Name, FG_ACCESS_LIST_DIR, FG_OP_DIR_CTRL);
    FltReleaseFileNameInformation(nameInfo);
    return ret;
}

static const FLT_OPERATION_REGISTRATION FgCallbacks[] = {
    { IRP_MJ_CREATE, 0, FgPreCreate, NULL },
    { IRP_MJ_READ, 0, FgPreReadWrite, NULL },
    { IRP_MJ_WRITE, 0, FgPreReadWrite, NULL },
    { IRP_MJ_SET_INFORMATION, 0, FgPreSetInformation, NULL },
    { IRP_MJ_DIRECTORY_CONTROL, 0, FgPreDirectoryControl, NULL },
    { IRP_MJ_OPERATION_END }
};

static NTSTATUS FgInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);
    return STATUS_SUCCESS;
}

static NTSTATUS FgFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    FgCloseCommPort();
    if (g_FilterHandle != NULL) {
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
    }
    FgCleanupPolicy();
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION FgRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    FgCallbacks,
    FgFilterUnload,
    FgInstanceSetup,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = FgInitPolicy();
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltRegisterFilter(DriverObject, &FgRegistration, &g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        FgCleanupPolicy();
        return status;
    }
    status = FgCreateCommPort();
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
        FgCleanupPolicy();
        return status;
    }
    status = FltStartFiltering(g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        FgCloseCommPort();
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
        FgCleanupPolicy();
        return status;
    }
    return STATUS_SUCCESS;
}
