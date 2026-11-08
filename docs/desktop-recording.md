# 桌面录制

录屏是独立的 X11 观察功能，不调用 SKILL，不创建或清理输入 pending，也不获取键鼠输入锁。
首版使用远端 GStreamer，录制整个指定 DISPLAY（含鼠标、菜单及弹窗），输出 VP8/WebM，无音频。
不自动激活、移动窗口或切换桌面；遮挡会如实录入。仅支持 Linux X11 GUI 主机。

## 使用

```bash
virtuoso-bridge record-start -p worker --display :2 --expected-pid 12345 --duration 300 --fps 10
virtuoso-bridge record-status -p worker --recording-id <返回的32位ID>
virtuoso-bridge record-stop -p worker --recording-id <ID>
virtuoso-bridge record-fetch -p worker --recording-id <ID> -o demo.webm
```

配置不在默认 `.env` 时，四条命令均传 `--env /path/to/.env`。省略 `--display` 时依次使用
`VB_DISPLAY_<profile>`、`VB_DISPLAY`；没有配置则拒绝猜测。指定 PID 时核对其用户、可执行文件、
DISPLAY 和进程起始标识；省略 PID 仅允许该 DISPLAY 恰好存在一个属于当前用户的 Virtuoso。
读取该进程的 Xauthority，无需保存或修改设计。

Windows 项目包装器：

```powershell
$envFile = "$env:USERPROFILE/.virtuoso-sessions/worker_a/.env"
tools/Invoke-VirtuosoBridge.ps1 record-start -Profile v231_worker_a -RecordEnvFile $envFile -Display :2 -RecordSeconds 30 -RecordFps 5
tools/Invoke-VirtuosoBridge.ps1 record-status <ID> -Profile v231_worker_a -RecordEnvFile $envFile
tools/Invoke-VirtuosoBridge.ps1 record-stop <ID> -Profile v231_worker_a -RecordEnvFile $envFile
tools/Invoke-VirtuosoBridge.ps1 record-fetch <ID> -Profile v231_worker_a -RecordEnvFile $envFile -Output test_output/demo.webm
```

## 生命周期与限制

- 默认 300 秒、10 FPS、128 MiB；可设置 1–3600 秒、1–30 FPS、1–512 MiB。
  大小限额按约 0.2 秒轮询，并包含正常结束时的封装开销，属于软上限。
- 录制脱离启动 SSH 连接；到时自动正常结束。停止写入独立录制目录的请求，监督进程仅控制自己启动的录制子进程组。
- 每个录制 ID 只能创建一次。启动回执丢失时按返回错误中的 ID 查询，禁止自动重新启动。
  可预先指定 `--recording-id`，在命令结果丢失前就持有查询凭据。
- 状态为 starting/running/finalizing/completed/failed/lost。stop 最多等待约 10 秒；如仍 finalizing，继续查询即可。
  不存在的监督进程报告 lost，不自动恢复。监督进程意外退出后，独立超时看门狗仍限制录制子进程的运行时间。
- 只有正常封装且完整解码通过后才标记 completed。旧版 gst-launch 正常处理 SIGINT 后可能退出 2，
  仅在主动停止且存在 EOS 证据、完整解码通过时接受；其他非零退出仍为失败。
- fetch 只下载 completed 视频，核验文件大小和 SHA256，保存 `.webm` 与 `.webm.json`；拒绝覆盖已有文件。
- 录制按远端用户、客户端 ID、profile 隔离。状态、日志、视频位于 GUI 主机
  `~/.virtuoso-bridge-recordings/<scope-hash>/<recording-id>/`，权限私有。结束与下载均保留远端文件，首版没有自动清理功能。
- 为避免 EDA 软件库覆盖系统插件，录制/解码子进程移除 LD_LIBRARY_PATH 和 LD_PRELOAD，不修改全局环境。

需要 `gst-launch-1.0`、`timeout` 和插件 ximagesrc、videoconvert、vp8enc、webmmux、matroskademux、vp8dec、fakesink。
未内置 MP4 转码、GIF 导出、关键帧提取、音频、区域录制或桌面分辨率变化跟踪。
视频显示界面过程，不能代替 Bridge 操作回执证明请求结果。
