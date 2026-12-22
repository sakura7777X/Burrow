# Burrow · 文件夹保险柜

在 Windows 11 上做出一个 V 盘：只有火狐和谷歌能往里放文件，放进去的自动上锁，只有手里的 64 位密钥能打开。用法见 `kit/先看我-安装和测试说明.html`。

还在测试阶段，**不要用来放真文件**。代码按 AGPL-3.0 公开（见 `LICENSE`）；用到的 WinFsp 是 GPLv3，AgeSharp 是 MIT。

| 文件夹 | 是什么 |
|---|---|
| src/Vault.Core | 所有规则：认人、上锁、授权、日志、Telegram、对话。与系统无关，在 Linux 上也能测 |
| src/Vault.Win | 问 Windows 的事：进程、签名、DPAPI、命名管道 |
| src/Vault.Service | 后台管家（LocalSystem 服务）和 V 盘 |
| src/Vault.App | 小窗口 |
| src/Vault.KeyTool | 钥匙工具：转成 age 身份、不靠管家取出 |
| src/Vault.Setup | 安装、更新、卸载 |
| tests/Vault.Tests | 规则测试：`dotnet run --project tests/Vault.Tests -c Release` |
| tests/fakefsd + Vault.FsBridge | 用假的内核驱动，测真的 WinFsp 用户态代码和 V 盘接头（Wine 里跑） |
| tests/Vault.VmTest | 在 Windows 虚拟机里跑的真测试 |

打包：`scripts/package.sh 输出文件夹 [官方 age.exe 所在文件夹]`，需要 .NET 10 SDK。

## 测到哪一步（2026-12-22）
- 跑过并通过：规则测试 32 项；假驱动测试全部；安装、更新、卸载（Wine）；谷歌自动化下载上传（Linux 版浏览器，没连 V 盘）；官方 age 工具开锁。
- 只编译过：真驱动下的 V 盘、真火狐和谷歌的签名核对、SYSTEM 下的 DPAPI、服务被强行结束后的自动重启、网络共享、火狐自动化、重启和 48 小时测试、GitHub 工作流程。
- 从没在真 Windows 上跑过。48 小时折磨测试和一周试用没做完以前，不能放真文件。

## 和最初设计不一样的地方
1. 没有备份功能。
2. 空文件和 `.tmp` 不在 60 秒后上锁，最多等 24 小时：火狐会先放空文件占名字，谷歌先用 `.tmp`。
3. V 盘没有子文件夹，也不支持附带流；“来自网络”的标记在取出时补。
4. 反复敲门的记录，前 10 分钟按分钟合并，之后按小时合并；Telegram 会把几条日志拼成一条消息。
5. 改任何设置都要密钥；从回收站放回、收回授权、提前上锁不用密钥。
6. 只认装在 Program Files 里的浏览器；别处的要在设置里加，加的时候照样核对签名。
7. 暂存的明文删除前先用零覆盖一遍（固态硬盘上不保证真的擦掉）。
8. 对照表用带校验的文件加一份备用，不用数据库；每个文件旁另存一张加密的“名字卡”，对照表丢了也能用密钥找回真名字。
9. 钥匙工具多了“不靠管家直接取出”。
10. Telegram 用 6 位数字配对，确认消息发到本人那里。
