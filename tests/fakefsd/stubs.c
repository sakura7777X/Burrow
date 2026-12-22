/* 测试专用：用不到的导出函数，占个位置，让 winfsp.net 能载入。 */
#define X __declspec(dllexport)
void FspServiceStopLoop(void) {} void FspLdapClose(void) {} unsigned long FspLdapConnect(void) { return 1; } unsigned long FspLdapGetDefaultNamingContext(void) { return 1; } unsigned long FspLdapGetTrustPosixOffset(void) { return 1; }
short _InterlockedOr16(short volatile *p, short v) { return __atomic_fetch_or(p, v, __ATOMIC_SEQ_CST); }
short _InterlockedAnd16(short volatile *p, short v) { return __atomic_fetch_and(p, v, __ATOMIC_SEQ_CST); }
#define S(n) X long n(void) { return 0xC0000002; }
S(FspServiceCreate) S(FspServiceDelete) S(FspServiceAllowConsoleMode) S(FspServiceRequestTime) S(FspServiceSetExitCode) S(FspServiceGetExitCode) S(FspServiceLoop) S(FspServiceStop) S(FspServiceLog)
