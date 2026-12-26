window.__ModuleLoader__.load({
  id: '@local/approval-translate',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const { useState } = React

    const TOOL_NAMES = {
      pwsh: '运行终端命令',
      bash: '运行终端命令',
      shell: '运行终端命令',
      write: '写文件',
      edit: '修改文件',
      read: '读取文件',
      read_image: '读取图片',
      glob: '查找文件',
      grep: '搜索文件内容',
      web_fetch: '访问网页',
      web_search: '联网搜索',
      present: '交付文件',
      plugin_manager: '管理 DSH 插件',
      schedule_create: '创建定时任务',
      schedule_edit: '修改定时任务',
      subagent: '派出子代理',
      workflow: '运行工作流',
      ask_user_question: '向你提问',
      terminal_send: '向终端输入内容',
      job_kill: '结束后台任务',
      cua_run_code: '电脑操控（GUI 自动化）',
      apply_patch: '应用补丁（改文件）',
      create_goal: '创建自治目标',
      update_goal: '更新自治目标',
      get_goal: '查看自治目标',
      schedule_view: '查看定时任务',
      schedule_list: '列出定时任务',
      send_message: '给子代理发消息',
      wait_agent: '等待子代理',
      list_agents: '列出子代理',
    }

    function parseArgs(call) {
      try {
        const value = JSON.parse(call.argsRaw)
        return value && typeof value === 'object' ? value : {}
      } catch {
        return {}
      }
    }

    function findCall(snapshot, callId) {
      for (const node of snapshot.nodes.values()) {
        if (node.kind !== 'tool-call') continue
        const root = node.data && node.data.root
        if (root && root.callId === callId && !('kind' in root) && root.phase === 'start') return root
      }
      return undefined
    }

    function patchFiles(patch) {
      const files = []
      for (const line of patch.split(/\r?\n/)) {
        const file = /^\*\*\* (Add File|Update File|Delete File):\s*(.+?)\s*$/.exec(line)
        if (file !== null) files.push({ op: file[1], path: file[2].replace(/^["']|["']$/g, '') })
        const move = /^\*\*\* Move to:\s*(.+?)\s*$/.exec(line)
        if (move !== null) files.push({ op: 'Move to', path: move[1].replace(/^["']|["']$/g, '') })
      }
      return files
    }

    function riskNotes(name, args, command) {
      const notes = []
      const add = (level, text) => notes.push({ level, text })
      const content = typeof args.content === 'string'
        ? args.content
        : `${typeof args.old_string === 'string' ? args.old_string : ''}\n${typeof args.new_string === 'string' ? args.new_string : ''}`
      if (command) {
        if (/\b(Remove-Item|rm|rmdir|rd|del|erase|unlink)\b/i.test(command)) add('warn', '会删除文件，删掉后 DSH 不能撤销')
        if (/git\s+(push[^\n]*--force|reset\s+--hard|clean\s+-[a-z]*f|checkout\s+--\s|restore\s+)/i.test(command)) add('warn', '会丢弃还没提交的改动')
        if (/(npm|pnpm|yarn)\s+(i|install|add)\s+[^\n]*(-g|--global)|pip\s+install|winget\s+install|choco\s+install/i.test(command)) add('warn', '会修改这台电脑的软件环境')
        if (/(schtasks|Register-ScheduledTask|New-ItemProperty[^\n]*(Run|RunOnce))/i.test(command)) add('error', '会留下开机自启或计划任务，关掉 DSH 后仍会执行')
        if (/(Set-ItemProperty|New-ItemProperty|reg(\.exe)?\s+add)[^\n]*(HKLM|HKCU|HKCR)/i.test(command)) add('warn', '会写注册表，影响系统和别的软件')
        if (/(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)/i.test(command) && /(-T\b|--upload-file|-d\s+@|--data-binary|-Method\s+Post)/i.test(command)) add('error', '会把本机数据发到网络')
        if (/(Stop-Process|taskkill|Stop-Service|sc(\.exe)?\s+stop)/i.test(command)) add('warn', '会结束正在运行的程序或服务')
        if (/(format\s+[a-z]:|diskpart|Clear-Disk|vssadmin\s+delete)/i.test(command)) add('error', '会清空磁盘或删卷影副本，无法恢复')
        if (/(iwr|curl|wget)[^\n]*\|\s*(iex|sh|bash|powershell)/i.test(command)) add('error', '会下载外部脚本并直接执行')
      }
      if (name === 'write' || name === 'edit') {
        const filePath = typeof args.file_path === 'string' ? args.file_path : ''
        if (/[A-Za-z]:\\(Windows|Program Files|ProgramData)\b/i.test(filePath)) add('error', '会写系统目录，可能影响 Windows 或其他软件')
        if (/[\\/]\.ssh([\\/]|$)|[\\/]\.env$/i.test(filePath)) add('error', '会改凭据或配置文件')
        if (/(console\.(log|debug|trace)\s*\(|(?:^|\n)\s*debugger\b)/.test(content)) add('warn', '内容里有调试语句，交付前容易忘删')
        if (/(api[_-]?key|secret|token|password)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}/i.test(content)) add('warn', '内容里疑似有明文密钥')
        if (typeof args.old_string === 'string' && typeof args.new_string === 'string' && args.old_string.length >= 240 && args.new_string.trim() === '') add('warn', '会一次删掉一大段代码')
      }
      if (name === 'apply_patch' && typeof args.input === 'string') {
        const patch = args.input
        const files = patchFiles(patch)
        if (files.some(file => file.op === 'Delete File')) add('warn', '会删除文件，删掉后 DSH 不能撤销')
        if (files.some(file => /[A-Za-z]:\\(Windows|Program Files|ProgramData)\b/i.test(file.path))) add('error', '会写系统目录，可能影响 Windows 或其他软件')
        if (files.some(file => /[\\/]\.ssh([\\/]|$)|[\\/]\.env$/i.test(file.path))) add('error', '会改凭据或配置文件')
        if (/(console\.(log|debug|trace)\s*\(|(?:^|\n)\s*debugger\b)/.test(patch)) add('warn', '内容里有调试语句，交付前容易忘删')
        if (/(api[_-]?key|secret|token|password)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}/i.test(patch)) add('warn', '内容里疑似有明文密钥')
        const removed = patch.split(/\r?\n/).filter(line => line.startsWith('-') && !line.startsWith('---')).join('\n')
        if (removed.length >= 240) add('warn', '会一次删掉一大段代码')
      }
      if (name === 'cua_run_code') add('warn', '会读屏、模拟鼠标键盘操作任意窗口，可能绕开文件/命令审查')
      if (name === 'plugin_manager' && /(install_bundle|remove_bundle|set_plugin|set_bundle|set_version_exemption)/i.test(String(args.action || ''))) {
        add('warn', '会安装/卸载/启停插件：等于运行新代码，可能注入工具和提示词')
      }
      if (name === 'schedule_create' || name === 'schedule_edit') add('error', '会留下无人值守的定时任务，之后会自动执行')
      if (name === 'workflow') add('warn', '会一次派出多个子代理，影响面大')
      if (name.startsWith('mcp__')) add('warn', '来自外部 MCP 服务器，会做什么、参数去哪不可见')
      if (name === 'create_goal') add('warn', '会让会话跨轮次自动继续执行')
      if (args.sandbox_permissions === 'danger-full-access') add('error', '会取消文件沙箱，允许读写整个磁盘')
      if (args.run_in_background === true) add('warn', '命令会在后台继续跑，结束后要记得收掉')
      return notes
    }

    function summaryLines(name, args) {
      const lines = []
      if (typeof args.command === 'string') lines.push(`要执行的命令：${args.command}`)
      if (typeof args.file_path === 'string') lines.push(`目标文件：${args.file_path}`)
      if (typeof args.old_string === 'string' || typeof args.new_string === 'string') {
        const before = typeof args.old_string === 'string' ? args.old_string.length : 0
        const after = typeof args.new_string === 'string' ? args.new_string.length : 0
        lines.push(`改动方式：把 ${before} 个字符替换成 ${after} 个字符`)
      }
      if (typeof args.url === 'string') lines.push(`访问地址：${args.url}`)
      if (name === 'apply_patch' && typeof args.input === 'string') {
        const files = patchFiles(args.input)
        const labelOf = op => op === 'Add File' ? '新增' : op === 'Update File' ? '修改' : op === 'Delete File' ? '删除' : '移动'
        if (files.length > 0) {
          lines.push(`补丁涉及 ${files.length} 个文件：${files.slice(0, 5).map(file => `${labelOf(file.op)} ${file.path}`).join('；')}${files.length > 5 ? ' …' : ''}`)
        }
      }
      if (name === 'cua_run_code' && typeof args.code === 'string') {
        lines.push(`电脑操控代码：${args.code.slice(0, 200)}${args.code.length > 200 ? ' …' : ''}`)
      }
      if (name === 'plugin_manager') {
        lines.push(`插件操作：${String(args.action || '')} ${String(args.target || '')}`.trim())
      }
      if (name === 'schedule_create' || name === 'schedule_edit') {
        const parts = []
        if (typeof args.title === 'string') parts.push(`标题：${args.title}`)
        if (typeof args.rrule === 'string') parts.push(`规则：${args.rrule}`)
        if (typeof args.target === 'string') parts.push(`目标：${args.target}`)
        if (parts.length > 0) lines.push(`定时任务：${parts.join('；')}`)
      }
      if (name === 'workflow' && args.meta && typeof args.meta === 'object') {
        const parts = [args.meta.name, args.meta.description].filter(value => typeof value === 'string' && value !== '')
        if (parts.length > 0) lines.push(`工作流：${parts.join(' — ')}`)
      }
      if (name === 'create_goal' && typeof args.objective === 'string') {
        lines.push(`目标：${args.objective.slice(0, 200)}${args.objective.length > 200 ? ' …' : ''}`)
      }
      return lines
    }

    function ApprovalTranslate(props) {
      const callId = props.callId
      const useChat = typeof props.useChat === 'function' ? props.useChat : null
      const call = useChat === null ? undefined : useChat(snapshot => findCall(snapshot, callId))
      const [open, setOpen] = useState(false)

      const args = call === undefined ? {} : parseArgs(call)
      const name = call === undefined ? '' : String(call.name || '')
      const label = name === '' ? '权限申请' : (TOOL_NAMES[name] || (name.startsWith('mcp__') ? `外部 MCP 工具 ${name}` : `调用工具 ${name}`))
      const command = typeof args.command === 'string'
        ? args.command
        : (name === 'terminal_send' && typeof args.text === 'string' ? args.text : '')
      const notes = riskNotes(name, args, command)
      const lines = call === undefined
        ? ['暂时读不到这次调用的参数；可以先看卡片里的命令或描述，稍后再点开也会更新。']
        : summaryLines(name, args)

      const preStyle = {
        flex: 1,
        minWidth: 0,
        margin: 0,
        fontFamily: 'ui-monospace, SFMono-Regular, Consolas, monospace',
        fontSize: 12,
        lineHeight: 1.5,
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-all',
        color: 'var(--dsw-alias-label-secondary)',
      }
      const buttonStyle = {
        flex: '0 0 auto',
        background: 'transparent',
        border: '1px solid var(--dsw-alias-border-l2)',
        borderRadius: 6,
        color: 'var(--dsw-alias-label-primary)',
        fontSize: 12,
        padding: '4px 10px',
        cursor: 'pointer',
        lineHeight: 1.2,
      }
      const panelStyle = {
        marginTop: 8,
        padding: '8px 10px',
        borderRadius: 8,
        background: 'var(--dsw-alias-bg-layer-2)',
        border: '1px solid var(--dsw-alias-border-l1)',
        fontSize: 12,
        lineHeight: 1.65,
        color: 'var(--dsw-alias-label-secondary)',
      }

      return h('div', { style: { display: 'flex', flexDirection: 'column' } },
        h('div', { style: { display: 'flex', gap: 8, alignItems: 'flex-start' } },
          h('pre', { style: preStyle }, command || label),
          h('button', {
            type: 'button',
            style: buttonStyle,
            onClick: () => setOpen(value => !value),
            'aria-expanded': open ? 'true' : 'false',
          }, open ? '收起' : '翻译'),
        ),
        open
          ? h('div', { style: panelStyle },
              h('div', { style: { color: 'var(--dsw-alias-label-primary)', fontWeight: 600, marginBottom: 4 } }, `这条权限申请在做什么：${label}`),
              ...lines.map(line => h('div', { key: line }, line)),
              notes.length > 0
                ? h('div', null,
                    h('div', { style: { marginTop: 6, color: 'var(--dsw-alias-label-primary)', fontWeight: 600 } }, '需要注意'),
                    ...notes.map((note, index) => h('div', {
                      key: `note-${index}`,
                      style: {
                        color: note.level === 'error'
                          ? 'var(--dsw-alias-state-error-primary)'
                          : 'var(--dsw-alias-state-warn-primary)',
                      },
                    }, `· ${note.text}`)),
                  )
                : h('div', { style: { marginTop: 6, color: 'var(--dsw-alias-state-success-primary)' } }, '没有检测到明显的破坏性动作；仍建议先确认命令和路径是不是你要求的。'),
              h('div', { style: { marginTop: 8 } }, '如果这条操作不是你要求的，选「取消」；确认没问题再允许。'),
            )
          : null,
      )
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        try {
          // priority 必须低于自带的 ApprovalCommand（0），否则同一单值插槽会冲突并让整个 Web 启动失败。
          ctx.slots.inject('conversation.approval.detail', () => ctx.slots.register(
            { name: 'conversation.approval.detail', priority: -1 },
            ApprovalTranslate,
          ))
        } catch (error) {
          // 注册失败只丢掉翻译按钮，绝不拖垮页面启动。
        }
      },
      __test: { riskNotes, summaryLines, patchFiles, TOOL_NAMES },
    }
  },
})
