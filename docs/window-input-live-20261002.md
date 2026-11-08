# 窗口输入现场验证：2026-10-02

## 环境和范围

- 虚拟机：`userone@192.168.73.130`；真实 Virtuoso IC23.1 PID `4630`，DISPLAY `:1`。
- 原生 XTest 与 xdotool 的完整动作测试在虚拟机独立 Xvfb `:2` 中运行，使用 PyGTK 可丢弃窗口。
  该夹具以 `argv[0]=virtuoso` 启动以覆盖生产 PID 选择入口，但它不是 Cadence 进程；
  以下明确区分 GTK 事件证据和真实 Virtuoso 回调证据。生产代码未增加测试绕过分支。
- 真实应用测试创建了两个本次拥有的非阻塞、modeless AppForm，只操作其按钮和关闭控件，
  不调用设计数据库修改或保存接口。原有原理图和版图窗口仅做识别、预演。
- 既有 Bridge daemon 未重启；新 X11 辅助脚本按需上传。

## 实际结果

| 检查 | 原生 XTest | xdotool | 证据 |
| --- | --- | --- | --- |
| 双击 | 通过 | 通过 | GTK 分别收到 1 个 double-click 事件 |
| 向下滚轮 3 步 | 通过 | 通过 | GTK 分别收到 3 个向下 scroll 事件 |
| Ctrl 拖动 | 通过 | 通过 | 各收到 4 个同时带 Ctrl/Button1 的插值移动事件 |
| 文本、Ctrl+A 替换 | 通过 | 通过 | 输入框读回均为 `verified` |
| F6 | 通过 | 通过 | GTK 分别收到 F6 键事件 |
| 同进程二级窗口和父窗口定位 | 通过 | 未单独复测 | GTK 弹窗经 PID、transient parent 定位 |
| 未聚焦弹窗的键盘拒绝 | 通过 | 未单独复测 | `sent=false`、`completion=not-sent` |
| 聚焦后 Escape 关闭弹窗 | 通过 | 未单独复测 | `unmapped.passed=true` |
| 拖动途中目标窗口被隐藏 | 通过 | 未单独复测 | 已发送 3 个事件后返回 unknown；未重放 |
| 异常后的释放 | 通过 | 未单独复测 | XQueryPointer mask=0，XQueryKeymap held_keys=0 |

图像点击在 GTK 客户区截图中匹配到按钮，分数 `1.0`，按钮回调计数从 `2` 增至 `3`。

在**真实 Virtuoso 表单** `VB  Input Proof 20261002` 中：

1. XTest 点击后，SKILL 读回回调计数 `1`。
2. xdotool 点击后，读回计数 `2`。
3. OpenCV 客户区匹配点击后，读回计数 `3`，匹配分数 `1.0`。
4. 关闭复测表单后，`unmapped.passed=true`；再次确认不可见后 `hiDeleteForm` 返回 `t`。

图像接口默认 `postcondition=none`，因此它的输入回执仍为 `verified=false`；
这里的点击成功依据是独立的 SKILL 回调计数读回，不是把图像匹配分数当作应用成功证明。
最终 Bridge 只读 `1+1` 返回 `2`，未改变既有 daemon epoch。

## 实测发现并修复的问题

### 厂商 Python 启动器压缩连续空格

虚拟机 PATH 的 `python3` 是厂商启动包装器。实测通过它传入 `title  double space`
后变为 `title double space`；系统 `/usr/bin/python` 则保留连续空格。
真实原理图标题中的 `schematic  Config:` 因而无法通过精确身份校验。

修复：远端 `expect-title` 和 `post-expect-title` 使用 UTF-8 Base64 参数传输，
辅助脚本再解码，保留原有明文入口兼容。修复后 CIW、原理图、版图三者预演均通过。
新增回归覆盖连续空格、Unicode、引号和辅助脚本解码。

### 关闭窗口时外框销毁竞态

真实表单已关闭，但第一次窗口清单读取在访问刚销毁的 WM 外框时失败。
原实现直接返回后置查询错误，即便请求了非零等待时限。

修复：仅对后置观察的 `_InspectionFailure` 在原有时限内重查，保留查询错误记录；
不重发输入，不把查询失败解释成窗口关闭。现场复测再次出现同样的外框消失错误，
重查一次后得到 `found=false`，最终验证通过。持续查询失败的回归仍要求失败关闭。

修复后聚焦回归：**163 passed**。没有执行全仓库检查点或 PDK/DRC/LVS 验证。

## 依赖、版本和源码身份

xdotool 不在 VM 默认 PATH。本次从 Fedora 官方 EPEL 7 归档下载发行包，在本次独占临时目录
解包使用；`rpm -Kv` 对 xdotool、libxdo 的签名和摘要均返回 OK。未使用 sudo，未修改系统包、
全局 PATH 或用户启动脚本。正式使用 `backend=xdotool` 仍需按用户选定方式配置依赖。

- 包：`xdotool-3.20150503.1-1.el7.x86_64.rpm`、`libxdo-3.20150503.1-1.el7.x86_64.rpm`。
- 二进制自身报告：`xdotool version 3.20151124.1`，与发行包命名不同，二者均如实记录。
- 来源：[xdotool RPM](https://archives.fedoraproject.org/pub/archive/epel/7/x86_64/Packages/x/xdotool-3.20150503.1-1.el7.x86_64.rpm)、[libxdo RPM](https://archives.fedoraproject.org/pub/archive/epel/7/x86_64/Packages/l/libxdo-3.20150503.1-1.el7.x86_64.rpm)。
- 最终远端辅助脚本：`/tmp/virtuoso_bridge_userone/lirongyun/x11/x11_07c002b1e436b097.py`。
- helper SHA-256：`07c002b1e436b097561d10bd98e709c7b38be55820f02ce0fba425918709c7c0`，已与本地文件比较一致。
- 客户端 x11.py SHA-256：`4a044e92503d0ab4fd35ae1a8d5a0b9914c4fa6f738bf3660516b1f69dc314e2`。

源码身份记录针对本次修复后的最终状态；前面的初始失败记录保留用于解释修复原因。

## 原始证据和清理

本地证据在父仓库忽略目录 `tmp/bridge-input-live-20261002/`，不纳入 Git：

- `verified-summary.json`：对事件日志、回调计数、清理和健康检查运行断言后的汇总。
- `native-events.jsonl`、`xdotool-events.jsonl`：应用接收的事件；native 日志含早先 xdotool 段，汇总按边界切分。
- `real-click-count.json`、`real-xdotool-count.json`、`real-image-count.json`：真实 SKILL 读回。
- `real-close-initial-failure.json`、`real-close.json`：外框竞态修复前后回执。
- `real-form.png`、`real-button.png`、`source-identity.json`：截图、模板与源码身份。
- `live.py`、`fixture.py`、`unmap_on_button.py`：本次现场夹具和驱动。

测试表单已关闭并删除；仅终止经 PID、命令行和工作目录验证属于本次测试的 GTK/Xvfb 进程。
未终止原有 Virtuoso/Xvnc 会话。临时包和日志目录保留为证据，未让其进入默认运行环境。
