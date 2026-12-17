#include <ntddk.h>

#define DEVICE_NAME_U      L"\\Device\\QuitPPLs"
#define DOS_DEVICE_NAME_U  L"\\DosDevices\\QuitPPLs"

#define IOCTL_CLEAR_PROTECTION \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_WRITE_DATA)

typedef struct _PS_PROTECTION {
    union {
        UCHAR Level;
        struct {
            UCHAR Type   : 3;
            UCHAR Audit  : 1;
            UCHAR Signer : 4;
        } Flags;
    } u;
} PS_PROTECTION, *PPS_PROTECTION;

/*
 * יש לאמת את ההיסט המדויק של Protection בתוך _EPROCESS עבור גרסת ובילד ה-Windows הספציפי:
 * ב-WinDbg: dt nt!_EPROCESS Protection
 */
#define EPROCESS_PROTECTION_OFFSET 0x5FA

NTKERNELAPI
NTSTATUS
PsLookupProcessByProcessId(
    _In_ HANDLE ProcessId,
    _Outptr_ PEPROCESS *Process
);

NTKERNELAPI
NTSTATUS
PsGetProcessExitStatus(
    _In_ PEPROCESS Process
);

DRIVER_UNLOAD UnloadDriver;
_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH DispatchCreateClose;

_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH DispatchDeviceControl;

VOID UnloadDriver(_In_ PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING dosDeviceName;
    RtlInitUnicodeString(&dosDeviceName, DOS_DEVICE_NAME_U);

    IoDeleteSymbolicLink(&dosDeviceName);

    if (DriverObject->DeviceObject != NULL) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }

    KdPrint(("QuitPPLs: Driver unloaded\n"));
}

NTSTATUS DispatchCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DispatchDeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR bytesReturned = 0;

    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_CLEAR_PROTECTION) {
        if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(ULONG)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else if (Irp->AssociatedIrp.SystemBuffer == NULL) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ULONG pid = *(ULONG *)Irp->AssociatedIrp.SystemBuffer;
            PEPROCESS process = NULL;

            if (pid == 0) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process);
                if (NT_SUCCESS(status)) {
                    if (PsGetProcessExitStatus(process) == STATUS_PENDING) {
                        PPS_PROTECTION protection =
                            (PPS_PROTECTION)((PUCHAR)process + EPROCESS_PROTECTION_OFFSET);

                        KdPrint((
                            "QuitPPLs: PID %lu current Level=0x%02X (Type=%u, Audit=%u, Signer=%u)\n",
                            pid,
                            protection->u.Level,
                            protection->u.Flags.Type,
                            protection->u.Flags.Audit,
                            protection->u.Flags.Signer
                        ));

                        protection->u.Level = 0;
                    } else {
                        status = STATUS_PROCESS_IS_TERMINATING;
                        KdPrint(("QuitPPLs: PID %lu is terminating\n", pid));
                    }

                    ObDereferenceObject(process);
                } else {
                    KdPrint(("QuitPPLs: PsLookupProcessByProcessId failed for PID %lu (0x%08X)\n", pid, status));
                }
            }
        }
    } else {
        status = STATUS_INVALID_DEVICE_REQUEST;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = bytesReturned;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING deviceName;
    UNICODE_STRING dosDeviceName;
    PDEVICE_OBJECT deviceObject = NULL;
    NTSTATUS status;

    RtlInitUnicodeString(&deviceName, DEVICE_NAME_U);
    RtlInitUnicodeString(&dosDeviceName, DOS_DEVICE_NAME_U);

    status = IoCreateDevice(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &deviceObject
    );
    if (!NT_SUCCESS(status)) {
        KdPrint(("QuitPPLs: IoCreateDevice failed (0x%08X)\n", status));
        return status;
    }

    IoDeleteSymbolicLink(&dosDeviceName);
    status = IoCreateSymbolicLink(&dosDeviceName, &deviceName);
    if (!NT_SUCCESS(status)) {
        KdPrint(("QuitPPLs: IoCreateSymbolicLink failed (0x%08X)\n", status));
        IoDeleteDevice(deviceObject);
        return status;
    }

    DriverObject->DriverUnload = UnloadDriver;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;

    KdPrint(("QuitPPLs: Driver loaded\n"));
    return STATUS_SUCCESS;
}
