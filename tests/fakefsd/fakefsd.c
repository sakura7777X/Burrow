/*
 * 测试专用：假的“内核那一半”。
 *
 * WinFsp 分两半：内核驱动，和 winfsp-x64.dll。Linux 上跑不了内核驱动，
 * 所以这里把 dll 里“跟驱动说话”的那个文件（fsctl.c）换成从网络口收请求，
 * 其余全部用 WinFsp 官方源码原样编译。这样 V 盘接头和 WinFsp 的权限检查等代码能真正跑起来。
 * 这个文件绝不会放进给用户的安装包。
 */
#include <winsock2.h>
#include <dll/library.h>

typedef struct ITEM { struct ITEM *Next; FSP_FSCTL_TRANSACT_REQ *Req; FSP_FSCTL_TRANSACT_RSP *Rsp; HANDLE Done; UINT64 Hint; } ITEM;
static CRITICAL_SECTION L; static HANDLE Sem; static ITEM *Head, *Tail, *Waiting; static UINT64 NextHint = 1; static volatile LONG Stopped; static HANDLE Token; static LONG Once;

static int All(SOCKET s, char *p, int n, int send_) { while (n > 0) { int k = send_ ? send(s, p, n, 0) : recv(s, p, n, 0); if (k <= 0) return 0; p += k; n -= k; } return 1; }

static DWORD WINAPI Conn(PVOID p)
{
    SOCKET s = (SOCKET)p; UINT32 h[2];
    while (All(s, (char *)h, 8, 0))
    {
        ITEM I = {0}; char *data = 0, *out = 0; UINT32 outLen = 0;
        I.Req = LocalAlloc(LPTR, h[0] + 8); if (!All(s, (char *)I.Req, h[0], 0)) break;
        if (h[1]) { data = LocalAlloc(LPTR, h[1]); if (!All(s, data, h[1], 0)) break; }
        I.Rsp = LocalAlloc(LPTR, FSP_FSCTL_TRANSACT_RSP_SIZEMAX); I.Done = CreateEventW(0, TRUE, FALSE, 0);
        switch (I.Req->Kind)
        {
        case FspFsctlTransactCreateKind: I.Req->Req.Create.AccessToken |= (UINT32)(UINT_PTR)Token; break;
        case FspFsctlTransactSetInformationKind: if ((10 == I.Req->Req.SetInformation.FileInformationClass || 65 == I.Req->Req.SetInformation.FileInformationClass) && I.Req->Req.SetInformation.Info.Rename.AccessToken) I.Req->Req.SetInformation.Info.Rename.AccessToken |= (UINT32)(UINT_PTR)Token; break;
        case FspFsctlTransactReadKind: out = LocalAlloc(LPTR, I.Req->Req.Read.Length + 16); I.Req->Req.Read.Address = (UINT64)(UINT_PTR)out; break;
        case FspFsctlTransactWriteKind: I.Req->Req.Write.Address = (UINT64)(UINT_PTR)data; break;
        case FspFsctlTransactQueryDirectoryKind: out = LocalAlloc(LPTR, I.Req->Req.QueryDirectory.Length + 16); I.Req->Req.QueryDirectory.Address = (UINT64)(UINT_PTR)out; break;
        }
        EnterCriticalSection(&L); I.Req->Hint = I.Hint = NextHint++; if (Tail) Tail->Next = &I; else Head = &I; Tail = &I; LeaveCriticalSection(&L); ReleaseSemaphore(Sem, 1, 0);
        if (Stopped || WAIT_OBJECT_0 != WaitForSingleObject(I.Done, 60000)) break;
        if (out && (INT32)I.Rsp->IoStatus.Status >= 0) outLen = I.Rsp->IoStatus.Information;
        { UINT32 r[2] = { I.Rsp->Size, outLen }; if (!All(s, (char *)r, 8, 1) || !All(s, (char *)I.Rsp, r[0], 1) || (outLen && !All(s, out, outLen, 1))) break; }
        LocalFree(I.Req); LocalFree(I.Rsp); if (data) LocalFree(data); if (out) LocalFree(out); CloseHandle(I.Done);
    }
    closesocket(s); return 0;
}

static DWORD WINAPI Listen(PVOID p)
{
    WSADATA w; SOCKET s; struct sockaddr_in a = {0}; char port[16] = "0"; WSAStartup(0x202, &w); GetEnvironmentVariableA("FAKEFSD_PORT", port, sizeof port);
    s = socket(AF_INET, SOCK_STREAM, 0); a.sin_family = AF_INET; a.sin_port = htons((unsigned short)atoi(port)); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 32)) return 1;
    for (;;) { SOCKET c = accept(s, 0, 0); if (c == INVALID_SOCKET) return 0; CloseHandle(CreateThread(0, 0, Conn, (PVOID)c, 0, 0)); }
}

FSP_API NTSTATUS FspFsctlCreateVolume(PWSTR DevicePath, const FSP_FSCTL_VOLUME_PARAMS *VolumeParams, PWCHAR VolumeNameBuf, SIZE_T VolumeNameSize, PHANDLE PVolumeHandle)
{
    if (0 == InterlockedExchange(&Once, 1))
    {
        HANDLE t; InitializeCriticalSection(&L); Sem = CreateSemaphoreW(0, 0, 0x7fffffff, 0);
        OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &t); DuplicateToken(t, SecurityIdentification, &Token); CloseHandle(t);
        CloseHandle(CreateThread(0, 0, Listen, 0, 0, 0));
    }
    Stopped = 0; lstrcpyW(VolumeNameBuf, L"\\Device\\Volume{fake}"); *PVolumeHandle = CreateEventW(0, TRUE, FALSE, 0);
    if (VolumeParams->FileInfoTimeout || VolumeParams->PostCleanupWhenModifiedOnly || VolumeParams->NamedStreams || VolumeParams->Prefix[0]) return STATUS_INVALID_PARAMETER; /* 方案要求：不缓存、每次都通知关闭、磁盘模式 */
    return STATUS_SUCCESS;
}
FSP_API NTSTATUS FspFsctlTransact(HANDLE VolumeHandle, PVOID ResponseBuf, SIZE_T ResponseBufSize, PVOID RequestBuf, SIZE_T *PRequestBufSize, BOOLEAN Batch)
{
    if (ResponseBufSize)
    {
        FSP_FSCTL_TRANSACT_RSP *R = ResponseBuf; ITEM **p; EnterCriticalSection(&L);
        for (p = &Waiting; *p; p = &(*p)->Next) if ((*p)->Hint == R->Hint) { ITEM *i = *p; *p = i->Next; memcpy(i->Rsp, R, R->Size); SetEvent(i->Done); break; }
        LeaveCriticalSection(&L);
    }
    if (0 == RequestBuf) return Stopped ? STATUS_CANCELLED : STATUS_SUCCESS;
    { HANDLE w[2] = { VolumeHandle, Sem }; DWORD r = WaitForMultipleObjects(2, w, FALSE, 1000); *PRequestBufSize = 0; if (Stopped || r == WAIT_OBJECT_0) return STATUS_CANCELLED; if (r == WAIT_TIMEOUT) return STATUS_SUCCESS; }
    EnterCriticalSection(&L); { ITEM *i = Head; if (i) { Head = i->Next; if (!Head) Tail = 0; memcpy(RequestBuf, i->Req, i->Req->Size); *PRequestBufSize = i->Req->Size; i->Next = Waiting; Waiting = i; } } LeaveCriticalSection(&L);
    return STATUS_SUCCESS;
}
FSP_API NTSTATUS FspFsctlStop(HANDLE V) { Stopped = 1; SetEvent(V); return STATUS_SUCCESS; }
FSP_API NTSTATUS FspFsctlStop0(HANDLE V) { return FspFsctlStop(V); }
FSP_API NTSTATUS FspFsctlNotify(HANDLE V, FSP_FSCTL_NOTIFY_INFO *N, SIZE_T S) { return STATUS_SUCCESS; }
FSP_API NTSTATUS FspFsctlPreflight(PWSTR P) { return STATUS_SUCCESS; }
FSP_API NTSTATUS FspFsctlMakeMountdev(HANDLE V, BOOLEAN P, GUID *U) { return STATUS_SUCCESS; }
FSP_API NTSTATUS FspFsctlUseMountmgr(HANDLE V, PWSTR M) { return STATUS_SUCCESS; }
FSP_API NTSTATUS FspFsctlGetVolumeList(PWSTR D, PWCHAR B, PSIZE_T S) { *S = 0; return STATUS_SUCCESS; }
NTSTATUS FspFsctlRegister(VOID) { return 0; } NTSTATUS FspFsctlUnregister(VOID) { return 0; } NTSTATUS FspNpRegister(VOID) { return 0; } NTSTATUS FspNpUnregister(VOID) { return 0; } NTSTATUS FspEventLogRegister(VOID) { return 0; } NTSTATUS FspEventLogUnregister(VOID) { return 0; }
VOID FspEventLogFinalize(BOOLEAN d) {} VOID FspServiceFinalize(BOOLEAN d) {} VOID fsp_fuse_finalize(BOOLEAN d) {} VOID fsp_fuse_finalize_thread(VOID) {}
FSP_API NTSTATUS FspMountSet(FSP_MOUNT_DESC *D) { return STATUS_SUCCESS; } FSP_API NTSTATUS FspMountRemove(FSP_MOUNT_DESC *D) { return STATUS_SUCCESS; }
#define STUB(n) FSP_API NTSTATUS n(VOID) { return STATUS_NOT_IMPLEMENTED; }
STUB(FspFsctlStopService0) FSP_API NTSTATUS FspFileSystemStopServiceIfNecessary_(VOID) { return 0; }
FSP_API NTSTATUS FspFsctlServiceVersion(PUINT32 v) { if (v) *v = 0x20002; return 0; } FSP_API NTSTATUS FspFsctlStartService(VOID) { return 0; } FSP_API NTSTATUS FspFsctlStopService(VOID) { return 0; } FSP_API NTSTATUS FspFsctlEnumServices(VOID (*C)(PVOID, PWSTR, BOOLEAN), PVOID X) { return 0; }
VOID FspServiceLogV_(VOID) {}
