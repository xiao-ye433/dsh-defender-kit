# DSH Defender Kit

两个面向 [DeepSeek Harness (DSH)](https://github.com/deepseek-ai/deepseek-harness) 的本地插件，放在同一个仓库里，按目录分别安装：

| 包 | 作用 |
|---|---|
| [`packages/dsh-defense`](packages/dsh-defense) | **DSH 巡防**：审计「有没有代码写了没删 / 有没有命令还在跑」，并在高风险工具调用真正执行前打回一次、要求自检，确认后凭一次性通行证放行；极少数硬规则永不放行。 |
| [`packages/approval-translate`](packages/approval-translate) | **权限申请翻译**：DSH 弹出「等待审批」时，在命令/说明行右侧加一个「翻译」按钮，点开在卡片内展开中文说明和风险提示。 |

## 安装

两个插件都是本地 bundle，安装方式相同：

1. 把 `packages/<包名>` 整个目录放到本机任意位置（例如 `D:\plugins\dsh-defense`）。
2. 打开 DSH → **插件** → **添加插件**，选择该目录（或在该页用「安装本地插件」）。
3. 安装后确认插件行是**开启**状态；`approval-translate` 的客户端半边需要**刷新一次页面**才会加载。
4. 改过插件里的 `client.js`/`index.js` 后，在插件页把该包**关闭再打开**（或重启 DSH）即可重载。

> 说明：插件目录里带 `cordis.patch.yml`，DSH 通过它把插件行注册进当前 Profile。

## 两个插件分别做什么

### dsh-defense（巡防）

- **`defense_audit`**：扫描所有在线会话的工作目录 + 配置的目录，报告：
  - 仍在执行：后台 job、终端会话、DSH 派生的 PowerShell/CMD 进程；
  - 遗漏代码：临时/备份文件、调试残留（`console.log`、行首 `debugger`、断点、TODO 注释）、Git 未跟踪与已改动项。
- **`tools/pre-execute` 防线**：对删除、强推、杀进程、全局安装、提权、计划任务、注册表、外发上传、后台常驻、完全访问、写工作区外、调试残留、明文密钥、大段删代码、改动防线自身等操作**打回**，附自检清单和一次性令牌；模型调用 `defense_ack` 自检通过后，原样重发即可放行。
- **硬规则**（不可放行）：清盘/格式化、关闭安全防护、删系统服务、删除盘符根/用户根/Windows 目录或递归删系统目录、下载即执行/编码载荷、凭据外传。

配置在 `packages/dsh-defense/cordis.patch.yml` 的 `config` 里：`scanRoots`、`recentHours`、`maxDepth`/`shallowDepth`、`passTtlMs`、`hardRules` 等。

### approval-translate（翻译）

- 注册进审批卡片的 `conversation.approval.detail` 插槽（`priority: -1` 覆盖自带实现），渲染命令/路径 + **「翻译」** 按钮；
- 点开显示：这次申请在做什么（工具名中文化）、要执行的命令或目标文件、风险提示（删除、强推、注册表、开机自启、外发、后台常驻、取消沙箱、调试残留、明文密钥等）；
- 注册失败会被 `try/catch` 兜住，不会拖垮 Web 启动。

## 兼容性

- 针对 DSH `0.2.2-rc.5` 的 Web 版 Profile 验证（Windows 11）；
- `approval-translate` 依赖审批卡片插槽 `conversation.approval.detail` 存在；如果未来 DSH 改了插槽名或优先级规则，按钮会静默不出现（不会影响启动）。

## License

MIT，见 [LICENSE](LICENSE)。
