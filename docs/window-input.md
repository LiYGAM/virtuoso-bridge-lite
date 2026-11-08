# 窗口输入、可选后端与图像定位

窗口输入走 GUI 主机上的 X11/SSH，不依赖 SKILL 事件循环，也不要求重启 Virtuoso。
同一桌面应串行操作。输入动作只发送一次；连接中断、回执丢失或后置条件失败都不能触发自动重放。

## 先选择进程和窗口

```bash
virtuoso-bridge input-targets --pid 12345 -p v231
virtuoso-bridge window-input 0x123 --expected-pid 12345 --expect-title 'Options' --action click --x 80 --y 40 --dry-run -p v231
```

PID 必须来自当前运行的 Virtuoso。`input-targets` 读取该进程的 DISPLAY/XAUTHORITY，
通过 PID、`WM_TRANSIENT_FOR`、`WM_CLIENT_LEADER` 证明窗口归属；不能证明归属、远端客户端
或属于其他进程的窗口不会成为输入目标。因此有些未提供归属属性的弹窗仍会被拒绝。
`--expected-parent 0x456` 可进一步要求直接 transient 父窗口一致，必须与 `--expected-pid` 同用。
新脚本建议都传 PID；旧的无 PID 调用保留原有 child 窗口发现路径，不具备进程隔离保证。

坐标相对于客户区，不包含窗口管理器边框。普通窗口的鼠标输入会抬升并聚焦目标。
传入 PID 后，如果坐标命中该窗口的已验证 transient 弹窗，或同 client leader 的标准菜单，
Bridge 会在抬升窗口前识别实际菜单，保留菜单的焦点和层叠顺序，并将按钮发往该位置。
调用方可以继续使用父窗口 ID 和父窗口坐标；回执用 `delivery_window_id` 记录实际命中的窗口，
`routing=owned-popup`、`focus_policy=preserve-popup` 说明采用了菜单路由。
直接指定菜单也会保留现有焦点。菜单超出父窗口坐标范围时，使用菜单 ID 及菜单客户区坐标。

普通鼠标动作不要求键盘焦点恰好位于目标；修饰键仍要求焦点位于目标或本次已验证的菜单。
键盘动作要求已有焦点位于目标或其子控件，且标题必须精确匹配。鼠标保持原有标题子串匹配规则，
建议使用完整标题。每次发送前检查身份和边界；事件间通过 Xlib 检查客户区几何，
按下按钮和修饰键前检查实际命中。已选择的菜单消失或被覆盖后，不能将点击改发给下面的父窗口。
这些检查不能使人与自动化的并发操作成为原子操作。

## 动作覆盖

| 动作 | 参数和范围 |
| --- | --- |
| `move` / `click` | `--x`、`--y`；按钮 `--button 1/2/3` |
| `double-click` | 同 click；`--click-interval-ms 20..1000`，默认 100 |
| `scroll` | 鼠标先到 x/y；`--scroll-steps -100..100`，非零，正数向上、负数向下 |
| `drag` | 起点 x/y、终点 `--to-x/--to-y`；支持原有时长、步数和按住时间 |
| `text` | 1–256 个可打印 ASCII 字符，不发送控制字符或中文 |
| `key` | 原有键名，加 F1–F12、PageUp、PageDown、Insert；支持 Ctrl/Shift/Alt/Super 组合 |

鼠标动作可加 `--modifiers Ctrl+Shift`。键盘组合使用 `--key Ctrl+F1`，不使用 `--modifiers`。

`--modifiers Super` 也走标准 admission/fence/结果账本。窗口管理器手势效果需观察确认；
几何或焦点变化仍可能使后续事件被拒绝，禁止自动重放。不得用拼接 Python helper 绕过正式派发。
发现已有按键、鼠标按钮或有影响的修饰状态时拒绝输入；不会清除用户按键状态。
失败时尽力释放本次注入的键和按钮，释放异常写入 `cleanup_errors`。

```bash
virtuoso-bridge window-input 0x123 --expected-pid 12345 --expect-title 'Options' --action double-click --x 80 --y 40 --allow-live -p v231
virtuoso-bridge window-input 0x123 --expected-pid 12345 --expect-title 'Options' --action scroll --x 80 --y 40 --scroll-steps -3 --allow-live -p v231
```

PowerShell 包装器对应参数：`-InputBackend`、`-ExpectedPid`、`-ExpectedParent`、`-Modifiers`、
`-ScrollSteps`、`-ClickIntervalMs`、`-PostTimeoutMs`，动作仍通过 `-PointerAction` 传入。
`input-targets -ExpectedPid 12345` 是只读检查，恢复隔离期间也允许执行。

## 可选 xdotool 适配器

默认 `--backend xtest`。指定 `--backend xdotool` 后，Bridge 把经过校验的事件转换为
xdotool 参数数组，并在 **Virtuoso GUI 主机** 上执行。需要在那里预先安装 xdotool；
Bridge 不自动安装。客户端 Windows 不需要安装 xdotool。现有 libX11/libXtst 仍是前提。

这不是复制第三方源码：xdotool 是独立依赖，Bridge 负责目标校验、时序、回执和释放。
不使用 `--clearmodifiers`、不通过 `--window` 绕过实际焦点，不做自动后端切换。
缺少依赖时在输入前报错；派发后失败报告未知结果。xdotool 每个事件有进程启动开销，
双击间隔和拖动时长不是实时保证，长文本可能耗尽动作预算；不能因此重发整段文本。

鼠标 `--dry-run` 只验证窗口、坐标、参数并列出事件，不激活窗口，也不证明后端可用。
键盘 dry-run 还检查焦点和键映射；选择 xdotool 时会做版本探测，仍不发送输入。

## 回执与等待验证

- `completion=not-sent`：没有尝试注入输入事件；抬升/聚焦等准备操作仍可能已发生。
- `completion=events-sent`：事件发送完成，不等于应用完成业务操作。
- `completion=unknown`：可能已经部分执行。`events_sent` 是已返回成功的事件数，不是应用确认数。
- `retry_safe=false`：所有输入都禁止自动重放，包括后置条件失败的输入。
- `verified=true`：仅代表显式请求的窗口后置条件通过。默认 `none` 的 `passed=null`、`verified=false`。

若鼠标移动已完成，但在按下任何按钮或修饰键前发现菜单消失、移动或命中不符，且 X11 同步正常，
回执为 `completion=events-sent`、`action_completion=not-sent`、`button_press_attempted=false`。
这是明确的“移动已发送、点击未发送”，业务结果仍为失败；完整的受管回执可以正常结案，
不留下需要人工接受的 `unknown`。下一次操作应根据新界面重新决定目标。带修饰键的点击也先完成
移动与命中检查，再注入修饰键。按钮/键已尝试、X11 或 SSH 结果不确定、释放或账本落盘失败仍保留未知状态。

可选后置条件：`still-mapped`、`unmapped`、`same-fingerprint`、`title-contains`。
`--post-timeout-ms 0..10000` 只轮询状态，不重复输入；默认 0，只观察一次。
`still-mapped` 和 `same-fingerprint` 不证明按钮动作或文本内容已被应用接收。

Python 提供等待唯一窗口 → 一次输入 → 等待窗口后置条件的流程：

```python
# client is an existing VirtuosoClient configured for the correct GUI host.
receipt = client.wait_and_input(
    pid=12345, expect_title="Options", timeout=10,
    action="key", key="Escape", allow_live=True,
    postcondition="unmapped", post_timeout_ms=2000,
)
```

等待按完整标题匹配；多个同名窗口会报歧义，需补 `window_id` 或 `expected_parent`。
等待超时只影响查询；单次 SSH/窗口查询另有自身超时，不能把它当作实时截止保证。
窗口管理器销毁外框造成的短暂查询失败，会在后置验证时限内重查，并记录在
`postcondition_observation_errors`。查询失败本身不代表窗口已关闭，也不会重发输入。
键盘例子要求输入前目标已有焦点。已有窗口可直接 `client.window_input(...)`，
只读清单可用 `client.input_targets(pid=...)`。

## 可选图像定位

在运行 Python 客户端的环境中安装 `pip install 'virtuoso-bridge[visual]'`；
源码开发安装可使用 `pip install -e '.[visual]'`。虚拟机不需要 OpenCV。
客户区抓图沿用现有 PyGTK/X11 路径，GUI 主机须有 `/usr/bin/python` 和 PyGTK；不可用会报错。

```python
receipt = client.click_image(
    pid=12345, expect_title="Options", window_id="0x123",
    template="apply-button.png", threshold=0.95,
    dry_run=True,  # Default: locate and validate without clicking.
)
# For a reviewed live action, explicitly use dry_run=False, allow_live=True
# and specify a suitable postcondition / application readback.
```

图像接口目前提供 Python API。它只截取已证明进程归属的客户区，拒绝低信息模板、低分匹配、
多个独立匹配和客户区尺寸不一致。抓图前后复核身份及几何，再把匹配中心作为客户区坐标交给
常规输入接口，远端发送前仍复核身份和几何。默认在派发前拒绝超过 10 秒的捕获流程，
`max_capture_age` 可设为大于 0、至多 30 秒。

这属于固定像素尺度模板匹配，不能推断控件含义，也不会自动适应 DPI、主题或缩放。
图像与按钮内容仍可能在校验后变化，宜选稳定控件。默认预演并不会缓存一个以后可直接执行的
坐标计划；每次调用重新捕获和匹配。图像命中本身不代表点击成功。

## 验证范围

回归覆盖传输不重试、部分失败释放、PID/父窗口筛选、Xlib 遮挡/几何检查、xdotool 参数适配、
等待与后置条件、客户区捕获及真实 OpenCV 合成图匹配。
2026-10-02 已追加虚拟机 XTest/xdotool 实际事件测试，并在 IC23.1 可丢弃表单中通过
SKILL 回调读回验证点击、图像定位点击和关闭，见[现场验证记录](window-input-live-20261002.md)。
这不覆盖所有厂商模态窗口、目标 PDK 或设计编辑行为。当前实现不支持 Wayland 原生输入。

2026-11-04 在 `centos7 / IC23.1-64b.43` 的可丢弃原生窗口中验证了父窗口→Options 菜单自动路由，
以及直接菜单点击；独立 SKILL 回调计数依次为 1、2，第二次另通过菜单关闭检查。
本次菜单路由、传输证据和 Session 结案聚焦检查共 160 项通过。复现文件与回执位于父项目
`test_output/bridge-popup-routing-20261104/`。A/B 当时未运行，仅部署相同 helper，不计作真实运行验收。

依赖接口参考：[xdotool 官方手册](https://github.com/jordansissel/xdotool/blob/main/xdotool.pod)、
[OpenCV 模板匹配文档](https://docs.opencv.org/4.x/d4/dc6/tutorial_py_template_matching.html)。
