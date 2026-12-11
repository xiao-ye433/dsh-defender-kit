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
      if (args.sandbox_permissions === 'danger-full-access') add('error', '会取消文件沙箱，允许读写整个磁盘')
      if (args.run_in_background === true) add('warn', '命令会在后台继续跑，结束后要记得收掉')
      return notes
    }

    function summaryLines(args) {
      const lines = []
      if (typeof args.command === 'string') lines.push(`要执行的命令：${args.command}`)
      if (typeof args.file_path === 'string') lines.push(`目标文件：${args.file_path}`)
      if (typeof args.old_string === 'string' || typeof args.new_string === 'string') {
        const before = typeof args.old_string === 'string' ? args.old_string.length : 0
        const after = typeof args.new_string === 'string' ? args.new_string.length : 0
        lines.push(`改动方式：把 ${before} 个字符替换成 ${after} 个字符`)
      }
      if (typeof args.url === 'string') lines.push(`访问地址：${args.url}`)
      return lines
    }

    function ApprovalTranslate(props) {
      const callId = props.callId
      const useChat = typeof props.useChat === 'function' ? props.useChat : null
      const call = useChat === null ? undefined : useChat(snapshot => findCall(snapshot, callId))
      const [open, setOpen] = useState(false)

      const args = call === undefined ? {} : parseArgs(call)
      const name = call === undefined ? '' : String(call.name || '')
      const label = name === '' ? '权限申请' : (TOOL_NAMES[name] || `调用工具 ${name}`)
      const command = typeof args.command === 'string'
        ? args.command
        : (name === 'terminal_send' && typeof args.text === 'string' ? args.text : '')
      const notes = riskNotes(name, args, command)
      const lines = call === undefined
        ? ['暂时读不到这次调用的参数；可以先看卡片里的命令或描述，稍后再点开也会更新。']
        : summaryLines(args)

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
    }
  },
})
