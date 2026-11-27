/*
 * MCGuardKernel - minimal anti-cheat kernel component.
 *
 * Prevents foreign processes from obtaining the rights needed to inject into a
 * protected game process (PROCESS_VM_WRITE / PROCESS_VM_OPERATION /
 * PROCESS_CREATE_THREAD) and reports every attempted open to user mode.
 *
 * This is a WDM driver. It must be signed to load on a normal machine; for
 * local testing enable test signing (see driver/README.md).
 */

#include <ntifs.h>
#include <ntddk.h>
#include <wdmsec.h>

#define MCGUARD_DEVICE_NAME   L"\\Device\\MCGuard"
#define MCGUARD_SYMLINK_NAME  L"\\DosDevices\\MCGuard"
#define MCGUARD_ALTITUDE      L"321000"

#define MCGUARD_MAX_PROTECTED   16
#define MCGUARD_MAX_VIOLATIONS  128
#define MCGUARD_MAX_ALLOWED     64

#define MCGUARD_IOCTL_PROTECT    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define MCGUARD_IOCTL_UNPROTECT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define MCGUARD_IOCTL_QUERY      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define MCGUARD_IOCTL_STATUS     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define MCGUARD_IOCTL_HANDLES    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define MCGUARD_IOCTL_ALLOW_PID  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define MCGUARD_STATE_UNSUPPORTED 0
#define MCGUARD_STATE_ACTIVE      1
#define MCGUARD_STATE_DEGRADED    2

/* These access masks live in winnt.h (user mode); define the subset we strip. */
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD  0x0002
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION   0x0008
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE       0x0020
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ        0x0010
#endif
#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME 0x0800
#endif
#ifndef THREAD_SET_CONTEXT
#define THREAD_SET_CONTEXT     0x0010
#endif
#ifndef THREAD_SET_INFORMATION
#define THREAD_SET_INFORMATION 0x0020
#endif
#ifndef THREAD_SUSPEND_RESUME
#define THREAD_SUSPEND_RESUME  0x0002
#endif
#ifndef THREAD_TERMINATE
#define THREAD_TERMINATE       0x0001
#endif

typedef struct _MCGUARD_PROTECT_REQUEST
{
    ULONG ProcessId;
    ULONG TrustedPid;
    ULONG Flags;
} MCGUARD_PROTECT_REQUEST, *PMCGUARD_PROTECT_REQUEST;

typedef struct _MCGUARD_VIOLATION
{
    ULONG OpenerPid;
    ULONG TargetPid;
    ULONG Access;
    ULONG Flags;
} MCGUARD_VIOLATION, *PMCGUARD_VIOLATION;

typedef struct _MCGUARD_STATUS
{
    ULONG Version;
    ULONG State;
    ULONG CallbackStatus;
    ULONG ProtectedCount;
} MCGUARD_STATUS, *PMCGUARD_STATUS;

typedef struct _MCGUARD_ENTRY
{
    ULONG Pid;
    ULONG TrustedPid;
    ULONG Flags;
    BOOLEAN Active;
    BOOLEAN SelfProtect; /* trusted guardian; not reported by QUERY_HANDLES */
} MCGUARD_ENTRY;

/* Dynamic resolution: avoids a hard import and header-version differences. */
#define SystemExtendedHandleInformation 64
typedef NTSTATUS (*PNT_QUERY_SYSTEM_INFORMATION)(ULONG, PVOID, ULONG, PULONG);

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
{
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX
{
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
} SYSTEM_HANDLE_INFORMATION_EX, *PSYSTEM_HANDLE_INFORMATION_EX;

static PNT_QUERY_SYSTEM_INFORMATION g_QuerySystemInformation = NULL;

static KSPIN_LOCK g_Lock;
static PDEVICE_OBJECT g_Device = NULL;
static PVOID g_Registration = NULL;
static NTSTATUS g_RegistrationStatus = STATUS_UNSUCCESSFUL;
static ULONG g_GatePid = 0;
static BOOLEAN g_GateActive = FALSE;

static MCGUARD_ENTRY g_Protected[MCGUARD_MAX_PROTECTED];
static ULONG g_AllowedPids[MCGUARD_MAX_ALLOWED];
static MCGUARD_VIOLATION g_Violations[MCGUARD_MAX_VIOLATIONS];
static ULONG g_ViolationHead = 0;
static ULONG g_ViolationCount = 0;

static UNICODE_STRING g_Altitude;
static OB_OPERATION_REGISTRATION g_Operations[2];
static OB_CALLBACK_REGISTRATION g_CallbackRegistration;

static OB_PREOP_CALLBACK_STATUS PreOperation(PVOID context, POB_PRE_OPERATION_INFORMATION info);

static ACCESS_MASK BuildDeniedMask(ULONG flags)
{
    ACCESS_MASK denied = 0;
    if (flags & 0x1) denied |= PROCESS_VM_WRITE;
    if (flags & 0x2) denied |= PROCESS_VM_OPERATION;
    if (flags & 0x4) denied |= PROCESS_CREATE_THREAD;
    if (flags & 0x20) denied |= PROCESS_VM_READ;
    if (flags & 0x40) denied |= PROCESS_SUSPEND_RESUME;
    if (denied == 0)
        denied = PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD |
                  PROCESS_SUSPEND_RESUME;
    return denied;
}

static ACCESS_MASK BuildThreadDeniedMask(VOID)
{
    return THREAD_SET_CONTEXT | THREAD_SET_INFORMATION |
           THREAD_SUSPEND_RESUME | THREAD_TERMINATE;
}

static PNT_QUERY_SYSTEM_INFORMATION GetQuerySystemInformation(void)
{
    if (g_QuerySystemInformation != NULL)
        return g_QuerySystemInformation;

    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"ZwQuerySystemInformation");
    g_QuerySystemInformation = (PNT_QUERY_SYSTEM_INFORMATION)MmGetSystemRoutineAddress(&name);
    return g_QuerySystemInformation;
}

static BOOLEAN IsAllowedOpener(ULONG pid)
{
    BOOLEAN found = FALSE;
    KIRQL irql;

    KeAcquireSpinLock(&g_Lock, &irql);
    for (ULONG i = 0; i < MCGUARD_MAX_ALLOWED; i++)
    {
        if (g_AllowedPids[i] != 0 && g_AllowedPids[i] == pid)
        {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_Lock, irql);
    return found;
}

static BOOLEAN IsProtectedTarget(ULONG pid, PULONG trustedPid, PULONG flags)
{
    BOOLEAN found = FALSE;
    KIRQL irql;

    KeAcquireSpinLock(&g_Lock, &irql);
    for (ULONG i = 0; i < MCGUARD_MAX_PROTECTED; i++)
    {
        if (g_Protected[i].Active && g_Protected[i].Pid == pid)
        {
            *trustedPid = g_Protected[i].TrustedPid;
            *flags = g_Protected[i].Flags;
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_Lock, irql);
    return found;
}

static VOID ProcessNotify(PEPROCESS process, HANDLE processId, BOOLEAN create)
{
    UNREFERENCED_PARAMETER(process);

    if (create)
        return;

    ULONG pid = (ULONG)(ULONG_PTR)processId;
    KIRQL irql;
    KeAcquireSpinLock(&g_Lock, &irql);
    for (ULONG i = 0; i < MCGUARD_MAX_PROTECTED; i++)
    {
        if (g_Protected[i].Active && g_Protected[i].Pid == pid)
            g_Protected[i].Active = FALSE;
    }
    for (ULONG i = 0; i < MCGUARD_MAX_ALLOWED; i++)
    {
        if (g_AllowedPids[i] == pid)
            g_AllowedPids[i] = 0;
    }
    if (g_GateActive && g_GatePid == pid)
    {
        g_GateActive = FALSE;
        g_GatePid = 0;
        for (ULONG i = 0; i < MCGUARD_MAX_PROTECTED; i++)
            g_Protected[i].Active = FALSE;
    }
    KeReleaseSpinLock(&g_Lock, irql);
}

static BOOLEAN UnicodeEndsWithIgnoreCase(PCUNICODE_STRING value, PCWSTR suffix)
{
    USHORT suffixBytes = (USHORT)(wcslen(suffix) * sizeof(WCHAR));
    if (value->Length < suffixBytes)
        return FALSE;

    PWCHAR start = (PWCHAR)((PUCHAR)value->Buffer + (value->Length - suffixBytes));
    for (USHORT i = 0; i < suffixBytes / sizeof(WCHAR); i++)
    {
        WCHAR a = start[i];
        WCHAR b = suffix[i];
        if (a >= L'A' && a <= L'Z') a += 32;
        if (b >= L'A' && b <= L'Z') b += 32;
        if (a != b)
            return FALSE;
    }
    return TRUE;
}

/* Gate: only our guardian may drive the control device. */
static BOOLEAN CallerIsGuardian(void)
{
    PUNICODE_STRING path = NULL;
    if (!NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &path)) || path == NULL)
        return FALSE;

    BOOLEAN ok = UnicodeEndsWithIgnoreCase(path, L"\\MCGuard.Guardian.exe");
    ExFreePool(path);
    return ok;
}

static NTSTATUS EnsureCallbacks(void)
{
    if (g_Registration != NULL)
        return STATUS_SUCCESS;

    RtlInitUnicodeString(&g_Altitude, MCGUARD_ALTITUDE);
    RtlZeroMemory(g_Operations, sizeof(g_Operations));
    g_Operations[0].ObjectType = PsProcessType;
    g_Operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    g_Operations[0].PreOperation = PreOperation;
    g_Operations[0].PostOperation = NULL;
    g_Operations[1].ObjectType = PsThreadType;
    g_Operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    g_Operations[1].PreOperation = PreOperation;
    g_Operations[1].PostOperation = NULL;

    RtlZeroMemory(&g_CallbackRegistration, sizeof(g_CallbackRegistration));
    g_CallbackRegistration.Version = OB_FLT_REGISTRATION_VERSION;
    g_CallbackRegistration.OperationRegistrationCount = 2;
    g_CallbackRegistration.Altitude = g_Altitude;
    g_CallbackRegistration.RegistrationContext = NULL;
    g_CallbackRegistration.OperationRegistration = g_Operations;

    g_RegistrationStatus = ObRegisterCallbacks(&g_CallbackRegistration, &g_Registration);
    if (NT_SUCCESS(g_RegistrationStatus))
        return g_RegistrationStatus;

    NTSTATUS combinedStatus = g_RegistrationStatus;
    g_Registration = NULL;
    DbgPrint("MCGuardKernel: combined ObRegisterCallbacks failed 0x%08X; retrying process-only\n",
             combinedStatus);

    /* Some Windows configurations accept process callbacks but reject a
       process+thread registration from a test-signed driver. Process-only
       still protects VM read/write/operation, create-thread and suspend. */
    RtlZeroMemory(g_Operations, sizeof(g_Operations));
    g_Operations[0].ObjectType = PsProcessType;
    g_Operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    g_Operations[0].PreOperation = PreOperation;
    g_Operations[0].PostOperation = NULL;

    RtlZeroMemory(&g_CallbackRegistration, sizeof(g_CallbackRegistration));
    g_CallbackRegistration.Version = OB_FLT_REGISTRATION_VERSION;
    g_CallbackRegistration.OperationRegistrationCount = 1;
    g_CallbackRegistration.Altitude = g_Altitude;
    g_CallbackRegistration.RegistrationContext = NULL;
    g_CallbackRegistration.OperationRegistration = g_Operations;

    g_RegistrationStatus = ObRegisterCallbacks(&g_CallbackRegistration, &g_Registration);
    if (!NT_SUCCESS(g_RegistrationStatus))
    {
        g_Registration = NULL;
        DbgPrint("MCGuardKernel: process-only ObRegisterCallbacks failed 0x%08X (combined 0x%08X)\n",
                 g_RegistrationStatus, combinedStatus);
    }
    return g_RegistrationStatus;
}

static VOID RecordViolation(ULONG opener, ULONG target, ULONG access)
{
    KIRQL irql;
    ULONG slot;

    KeAcquireSpinLock(&g_Lock, &irql);
    if (g_ViolationCount < MCGUARD_MAX_VIOLATIONS)
    {
        slot = (g_ViolationHead + g_ViolationCount) % MCGUARD_MAX_VIOLATIONS;
        g_ViolationCount++;
    }
    else
    {
        slot = g_ViolationHead;
        g_ViolationHead = (g_ViolationHead + 1) % MCGUARD_MAX_VIOLATIONS;
    }

    g_Violations[slot].OpenerPid = opener;
    g_Violations[slot].TargetPid = target;
    g_Violations[slot].Access = access;
    g_Violations[slot].Flags = 0;
    KeReleaseSpinLock(&g_Lock, irql);
}

static OB_PREOP_CALLBACK_STATUS PreOperation(PVOID context, POB_PRE_OPERATION_INFORMATION info)
{
    ULONG targetPid;
    ULONG trustedPid = 0;
    ULONG flags = 0;
    ULONG openerPid;
    ACCESS_MASK* access;
    ACCESS_MASK denied = 0;

    UNREFERENCED_PARAMETER(context);

    if (info->KernelHandle)
        return OB_PREOP_SUCCESS;

    if (info->ObjectType == *PsProcessType)
    {
        targetPid = (ULONG)(ULONG_PTR)PsGetProcessId((PEPROCESS)info->Object);
        denied = BuildDeniedMask(flags);
    }
    else if (info->ObjectType == *PsThreadType)
    {
        targetPid = (ULONG)(ULONG_PTR)PsGetThreadProcessId((PETHREAD)info->Object);
        denied = BuildThreadDeniedMask();
    }
    else
    {
        return OB_PREOP_SUCCESS;
    }

    if (!IsProtectedTarget(targetPid, &trustedPid, &flags))
        return OB_PREOP_SUCCESS;

    openerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (openerPid == targetPid || openerPid == trustedPid || openerPid == 4)
        return OB_PREOP_SUCCESS;

    /* Signed Discord/Medal processes are enrolled by the guardian after it
       verifies their install path, signer, version and database hash. */
    if (IsAllowedOpener(openerPid))
        return OB_PREOP_SUCCESS;

    /* Process flags are not used for the thread mask. */
    if (info->ObjectType == *PsProcessType)
        denied = BuildDeniedMask(flags);

    if (info->Operation == OB_OPERATION_HANDLE_CREATE)
        access = &info->Parameters->CreateHandleInformation.DesiredAccess;
    else
        access = &info->Parameters->DuplicateHandleInformation.DesiredAccess;

    if ((*access & denied) != 0)
    {
        RecordViolation(openerPid, targetPid, *access);
        *access &= ~denied;
    }

    return OB_PREOP_SUCCESS;
}

static NTSTATUS DispatchCreateClose(PDEVICE_OBJECT device, PIRP irp)
{
    UNREFERENCED_PARAMETER(device);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchIoctl(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    ULONG callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inputLength = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG information = 0;

    UNREFERENCED_PARAMETER(device);

    switch (code)
    {
    case MCGUARD_IOCTL_PROTECT:
    {
        PMCGUARD_PROTECT_REQUEST request = (PMCGUARD_PROTECT_REQUEST)buffer;
        if (request == NULL || inputLength < sizeof(MCGUARD_PROTECT_REQUEST))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (request->ProcessId == 0 || request->ProcessId == 4)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (g_GateActive && callerPid != g_GatePid)
        {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        if (request->TrustedPid != callerPid || !CallerIsGuardian())
        {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        if (!NT_SUCCESS(EnsureCallbacks()))
        {
            status = STATUS_NOT_SUPPORTED;
            break;
        }

        KIRQL irql;
        BOOLEAN placed = FALSE;
        KeAcquireSpinLock(&g_Lock, &irql);
        for (ULONG i = 0; i < MCGUARD_MAX_PROTECTED; i++)
        {
            if (g_Protected[i].Active && g_Protected[i].Pid == request->ProcessId)
            {
                g_Protected[i].TrustedPid = request->TrustedPid;
                g_Protected[i].Flags = request->Flags;
                g_Protected[i].SelfProtect = FALSE;
                placed = TRUE;
                break;
            }
        }
        if (!placed)
        {
            for (ULONG i = 0; i < MCGUARD_MAX_PROTECTED; i++)
            {
                if (!g_Protected[i].Active)
                {
                    g_Protected[i].Pid = request->ProcessId;
                    g_Protected[i].TrustedPid = request->TrustedPid;
                    g_Protected[i].Flags = request->Flags;
                    g_Protected[i].Active = TRUE;
                    g_Protected[i].SelfProtect = FALSE;
                    placed = TRUE;
                    break;
                }
            }
        }

        /* Protect the supervisor itself as well. The launcher already holds an
           inherited handle, so this blocks new same-user suspend/inject opens,
           not the launcher's stop path. SelfProtect entries are excluded from
           handle-table reports to avoid flagging the launcher's inherited handle. */
        if (placed)
        {
            BOOLEAN guardianPlaced = FALSE;
            for (ULONG i = 0; i < MCGUARD_MAX_PROTECTED; i++)
            {
                if (g_Protected[i].Active && g_Protected[i].Pid == request->TrustedPid)
                {
                    g_Protected[i].TrustedPid = request->TrustedPid;
                    g_Protected[i].Flags = request->Flags;
                    g_Protected[i].SelfProtect = TRUE;
                    guardianPlaced = TRUE;
                    break;
                }
            }
            for (ULONG i = 0; i < MCGUARD_MAX_PROTECTED && !guardianPlaced; i++)
            {
                if (!g_Protected[i].Active)
                {
                    g_Protected[i].Pid = request->TrustedPid;
                    g_Protected[i].TrustedPid = request->TrustedPid;
                    g_Protected[i].Flags = request->Flags;
                    g_Protected[i].Active = TRUE;
                    g_Protected[i].SelfProtect = TRUE;
                    guardianPlaced = TRUE;
                }
            }
            if (!guardianPlaced)
                placed = FALSE;
        }
        KeReleaseSpinLock(&g_Lock, irql);

        if (!placed)
        {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        g_GatePid = callerPid;
        g_GateActive = TRUE;
        status = STATUS_SUCCESS;
        break;
    }

    case MCGUARD_IOCTL_UNPROTECT:
    {
        if (!g_GateActive || callerPid != g_GatePid)
        {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        if (buffer == NULL || inputLength < sizeof(ULONG))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        ULONG pid = *(PULONG)buffer;
        KIRQL irql;
        KeAcquireSpinLock(&g_Lock, &irql);
        for (ULONG i = 0; i < MCGUARD_MAX_PROTECTED; i++)
        {
            if (g_Protected[i].Active && g_Protected[i].Pid == pid)
            {
                g_Protected[i].Active = FALSE;
                break;
            }
        }
        KeReleaseSpinLock(&g_Lock, irql);
        status = STATUS_SUCCESS;
        break;
    }

    case MCGUARD_IOCTL_QUERY:
    {
        if (!g_GateActive || callerPid != g_GatePid)
        {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        if (buffer == NULL || outputLength < sizeof(MCGUARD_VIOLATION))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        ULONG capacity = outputLength / sizeof(MCGUARD_VIOLATION);
        ULONG copied;
        KIRQL irql;

        KeAcquireSpinLock(&g_Lock, &irql);
        copied = (capacity < g_ViolationCount) ? capacity : g_ViolationCount;
        for (ULONG i = 0; i < copied; i++)
        {
            ULONG slot = (g_ViolationHead + i) % MCGUARD_MAX_VIOLATIONS;
            ((PMCGUARD_VIOLATION)buffer)[i] = g_Violations[slot];
        }
        g_ViolationHead = (g_ViolationHead + copied) % MCGUARD_MAX_VIOLATIONS;
        g_ViolationCount -= copied;
        KeReleaseSpinLock(&g_Lock, irql);

        information = copied * sizeof(MCGUARD_VIOLATION);
        status = STATUS_SUCCESS;
        break;
    }

    case MCGUARD_IOCTL_HANDLES:
    {
        if (!g_GateActive || callerPid != g_GatePid)
        {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        if (buffer == NULL || outputLength < sizeof(MCGUARD_VIOLATION))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        PNT_QUERY_SYSTEM_INFORMATION query = GetQuerySystemInformation();
        if (query == NULL)
        {
            status = STATUS_NOT_SUPPORTED;
            break;
        }

        ULONG capacity = outputLength / sizeof(MCGUARD_VIOLATION);
        ULONG count = 0;
        MCGUARD_ENTRY entries[MCGUARD_MAX_PROTECTED];
        KIRQL irql;

        KeAcquireSpinLock(&g_Lock, &irql);
        RtlCopyMemory(entries, g_Protected, sizeof(entries));
        KeReleaseSpinLock(&g_Lock, irql);

        for (ULONG e = 0; e < MCGUARD_MAX_PROTECTED && count < capacity; e++)
        {
            if (!entries[e].Active || entries[e].SelfProtect)
                continue;

            PEPROCESS process = NULL;
            if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)entries[e].Pid, &process)))
                continue;

            ACCESS_MASK denied = BuildDeniedMask(entries[e].Flags);
            PVOID info = NULL;
            ULONG size = 0x10000;
            KAPC_STATE apc;
            BOOLEAN attached = FALSE;

            /* The system handle table query is privilege-gated; run it as SYSTEM. */
            if (PsInitialSystemProcess != NULL)
            {
                KeStackAttachProcess(PsInitialSystemProcess, &apc);
                attached = TRUE;
            }

            for (int attempt = 0; attempt < 3; attempt++)
            {
                info = ExAllocatePool2(POOL_FLAG_NON_PAGED, size, 'gHcM');
                if (info == NULL)
                    break;

                ULONG needed = 0;
                NTSTATUS qs = query(SystemExtendedHandleInformation, info, size, &needed);
                if (qs == STATUS_INFO_LENGTH_MISMATCH)
                {
                    ExFreePoolWithTag(info, 'gHcM');
                    info = NULL;
                    if (needed <= size || needed > 32 * 1024 * 1024)
                        break;
                    size = needed + 0x1000;
                    continue;
                }

                if (!NT_SUCCESS(qs))
                {
                    ExFreePoolWithTag(info, 'gHcM');
                    info = NULL;
                }
                break;
            }

            if (attached)
                KeUnstackDetachProcess(&apc);

            if (info != NULL)
            {
                PSYSTEM_HANDLE_INFORMATION_EX handles = (PSYSTEM_HANDLE_INFORMATION_EX)info;
                for (ULONG_PTR i = 0; i < handles->NumberOfHandles && count < capacity; i++)
                {
                    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX* entry = &handles->Handles[i];
                    if (entry->Object != process)
                        continue;

                    ULONG opener = (ULONG)entry->UniqueProcessId;
                    if (opener == entries[e].Pid || opener == entries[e].TrustedPid || opener == 4)
                        continue;
                    if ((entry->GrantedAccess & denied) == 0)
                        continue;

                    PMCGUARD_VIOLATION report = &((PMCGUARD_VIOLATION)buffer)[count++];
                    report->OpenerPid = opener;
                    report->TargetPid = entries[e].Pid;
                    report->Access = entry->GrantedAccess;
                    report->Flags = 0;
                }
                ExFreePoolWithTag(info, 'gHcM');
            }

            ObDereferenceObject(process);
        }

        information = count * sizeof(MCGUARD_VIOLATION);
        status = STATUS_SUCCESS;
        break;
    }

    case MCGUARD_IOCTL_ALLOW_PID:
    {
        if (!g_GateActive || callerPid != g_GatePid)
        {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        if (buffer == NULL || inputLength < sizeof(ULONG))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        ULONG pid = *(PULONG)buffer;
        if (pid == 0 || pid == 4 || pid == callerPid)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        KIRQL irql;
        BOOLEAN placed = FALSE;
        KeAcquireSpinLock(&g_Lock, &irql);
        for (ULONG i = 0; i < MCGUARD_MAX_ALLOWED; i++)
        {
            if (g_AllowedPids[i] == pid)
            {
                placed = TRUE;
                break;
            }
        }
        if (!placed)
        {
            for (ULONG i = 0; i < MCGUARD_MAX_ALLOWED; i++)
            {
                if (g_AllowedPids[i] == 0)
                {
                    g_AllowedPids[i] = pid;
                    placed = TRUE;
                    break;
                }
            }
        }
        KeReleaseSpinLock(&g_Lock, irql);

        status = placed ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
        break;
    }

    case MCGUARD_IOCTL_STATUS:
    {
        if (buffer == NULL || outputLength < sizeof(MCGUARD_STATUS))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        PMCGUARD_STATUS out = (PMCGUARD_STATUS)buffer;
        ULONG count = 0;
        KIRQL irql;

        KeAcquireSpinLock(&g_Lock, &irql);
        for (ULONG i = 0; i < MCGUARD_MAX_PROTECTED; i++)
            if (g_Protected[i].Active)
                count++;
        KeReleaseSpinLock(&g_Lock, irql);

        out->Version = 1;
        out->State = (g_Registration != NULL) ? MCGUARD_STATE_ACTIVE
                    : (g_Device != NULL ? MCGUARD_STATE_DEGRADED : MCGUARD_STATE_UNSUPPORTED);
        out->CallbackStatus = (ULONG)g_RegistrationStatus;
        out->ProtectedCount = count;
        information = sizeof(MCGUARD_STATUS);
        status = STATUS_SUCCESS;
        break;
    }
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = information;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static VOID DriverUnload(PDRIVER_OBJECT driver)
{
    UNICODE_STRING symlink;
    RtlInitUnicodeString(&symlink, MCGUARD_SYMLINK_NAME);

    PsSetCreateProcessNotifyRoutine(ProcessNotify, TRUE);

    if (g_Registration != NULL)
    {
        ObUnRegisterCallbacks(g_Registration);
        g_Registration = NULL;
    }

    IoDeleteSymbolicLink(&symlink);
    if (g_Device != NULL)
    {
        IoDeleteDevice(g_Device);
        g_Device = NULL;
    }

    UNREFERENCED_PARAMETER(driver);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    UNICODE_STRING deviceName;
    UNICODE_STRING symlinkName;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(registryPath);

    KeInitializeSpinLock(&g_Lock);
    RtlZeroMemory(g_Protected, sizeof(g_Protected));
    RtlZeroMemory(g_Violations, sizeof(g_Violations));

    RtlInitUnicodeString(&deviceName, MCGUARD_DEVICE_NAME);
    RtlInitUnicodeString(&symlinkName, MCGUARD_SYMLINK_NAME);

    /*
     * Use IoCreateDeviceSecure so the I/O manager owns and references the
     * security descriptor. Assigning a static descriptor directly to
     * DeviceObject->SecurityDescriptor caused an invalid-reference-count
     * bugcheck (0x139, parameter 0xE) during unload/delete.
     *
     * Everyone gets full access so the non-elevated guardian can open the
     * control device; production should narrow this to SYSTEM + Administrators
     * and use a service-owned launcher.
     */
    {
        UNICODE_STRING sddl;
        RtlInitUnicodeString(&sddl,
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;WD)");

        status = IoCreateDeviceSecure(driver, 0, &deviceName, FILE_DEVICE_UNKNOWN,
                                      FILE_DEVICE_SECURE_OPEN, FALSE, &sddl, NULL,
                                      &g_Device);
    }
    if (!NT_SUCCESS(status))
        return status;

    g_Device->Flags |= DO_BUFFERED_IO;

    status = IoCreateSymbolicLink(&symlinkName, &deviceName);
    if (!NT_SUCCESS(status))
    {
        IoDeleteDevice(g_Device);
        g_Device = NULL;
        return status;
    }

    driver->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    driver->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoctl;
    driver->DriverUnload = DriverUnload;

    /* Detection state (Ob callbacks) is registered lazily on the first
       authorised IOCTL_PROTECT — see EnsureCallbacks(). */
    if (!NT_SUCCESS(PsSetCreateProcessNotifyRoutine(ProcessNotify, FALSE)))
        DbgPrint("MCGuardKernel: PsSetCreateProcessNotifyRoutine failed\n");

    return STATUS_SUCCESS;
}
