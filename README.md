# dsh-sensitive-guard

**把密钥挡在模型上下文之外。** 你贴进对话的 API Key、agent 读到的 `.env`、工具返回的 `config.json` 里的密码，在进入模型上下文之前就被换成 `<SG_1e62c5fe7944>` 这样的占位符。明文用 AES-256-GCM 加密留在本机，点一下小锁才看得见——模型拿到的永远只是代号。

[![npm version](https://img.shields.io/npm/v/dsh-sensitive-guard?color=3d8f66)](https://www.npmjs.com/package/dsh-sensitive-guard)
[![npm downloads](https://img.shields.io/npm/dm/dsh-sensitive-guard?color=3d8f66)](https://www.npmjs.com/package/dsh-sensitive-guard)
[![GitHub stars](https://img.shields.io/github/stars/wangxy496/dsh-sensitive-guard?color=3d8f66)](https://github.com/wangxy496/dsh-sensitive-guard/stargazers)
[![license](https://img.shields.io/npm/l/dsh-sensitive-guard?color=3d8f66)](./LICENSE)
[![dsh](https://img.shields.io/badge/dsh-%E2%89%A50.2.0-3d8f66)](https://github.com/deepseek-ai/deepseek-harness)

中文 · [English](README.en.md)

```bash
dsh plugin add dsh-sensitive-guard
```

**如果它帮你挡掉过一次不该进上下文的密钥，[⭐ 给个 star](https://github.com/wangxy496/dsh-sensitive-guard/stargazers) 是最直接的帮助。**

<img src="https://cdn.jsdelivr.net/gh/wangxy496/dsh-sensitive-guard@main/docs/chat-masked.png" width="640" alt="对话里被遮住的凭证：sk- 后面跟一个锁形胶囊">

*输入 `sk-proj-…` 就变成这样；点开锁看明文，20 秒后自动遮回。*

## 为什么需要它

一段对话里只要贴过一次 `.env`、让 agent `cat config.json`，密钥就永久留在了**会话日志、模型上下文，以及你随手分享的截图**里。

| | 模型上下文 | 落盘的会话日志 | 你的屏幕 |
| --- | --- | --- | --- |
| 不用它 | `sk-proj-abcdef…` 完整明文 | 完整明文 | 完整明文 |
| 用它 | `<SG_1e62c5fe7944>` | `v1:iv:tag:密文`（AES-256-GCM） | 锁，点开才向本机要明文 |

它不做出口改写、不做沙箱、也不替代密钥轮换。它只保证一件事：**密钥不会因为你的一次复制粘贴，变成模型上下文里的一段可读文本。**

## 安装

```bash
dsh plugin add dsh-sensitive-guard
```

要求 dsh 0.2.0 以上、Node 18 以上。Windows 11 和 Ubuntu 22.04 实测过，macOS 没测。

装完在设置页会多出「敏感保护」一节。发一句：

```
我的 api key 是 sk-proj-abcdefghijklmnopqrstuvwx
```

应该显示成 `我的 api key 是 sk-` 加一个锁形胶囊。点开能看到明文，20 秒后自动遮回。再看「设置 → 敏感保护」，最下面一行 `inline reveal:` 显示 `ok` 就正常，显示别的就翻到文末「卸载和故障」。

<details>
<summary>不用 CLI：手改 package.json</summary>

编辑 `~/.dsh/profiles/<profile>/package.json`：

```json
{
  "dependencies": {
    "dsh-sensitive-guard": "0.5.7"
  },
  "dsh": {
    "profile": {
      "bundles": ["dsh-sensitive-guard"]
    }
  }
}
```

`bundles` 里保留原有条目，只追加这一项。然后在同目录跑 `pnpm install`，重启 dsh。

</details>

<details>
<summary>本地改代码：link 模式</summary>

把版本号换成 `"link:/absolute/path/to/sensitive-guard"`，源码改动立刻生效，但 host 端的改动还是要重启进程。

</details>

## 长什么样

点一下锁，就地显示明文，20 秒后自动遮回：

<img src="https://cdn.jsdelivr.net/gh/wangxy496/dsh-sensitive-guard@main/docs/chat-revealed.png" width="640" alt="点开后显示明文">

设置页列出保管库里全部条目，行尾的锁同样能揭示；旁边的「复制明文」直接把值写进剪贴板（走本机接口，明文不进模型上下文）：

<img src="https://cdn.jsdelivr.net/gh/wangxy496/dsh-sensitive-guard@main/docs/settings.png" width="720" alt="设置页">

## 日常怎么用

**对话里看明文。** 用户消息里的占位符会渲染成可点的胶囊，颜色按类型分：密码红、token 紫、key 绿、其它蓝，点开后统一变橙。点击走本机接口，明文不经过模型。

只有用户消息能点。AI 回复和工具结果走另一套节点渲染，宿主没留「包一层」的口子，要接就得整体替换助手的消息渲染，宿主升级会白屏，所以没做。那些位置到设置页看。

**设置页**分两个标签。「敏感数据管理」是保管库：列表只留名称/值、分类、规则三列，手动录入的名称和自定义分类直接显示；点小锁可临时查看明文（单行显示、悬停看全文），旁边的「复制明文」按钮走本机接口取完整明文写到剪贴板——浏览器直连、记审计、**明文不进模型上下文**；录错了可以删。顶部「添加敏感数据」是弹窗，填名称、明文、类型（选「自定义分类…」可以自己起分类名），明文直接加密进保管库、**不写 `rules.json`**，以后这段值出现就自动遮。「自动检测规则」列出 242 条规则（221 条上游 + 21 条内置），能搜名称/关键词、按全部/已开/已关筛选、每页 20 条翻页（共 13 页）、逐条开关；默认「已开启优先」排序，14 条默认关的集中在最后两页。tab 栏右侧有个「鼓励一下 ★」文字链接，点了会新开标签到 GitHub 仓库。

顶部状态条分两类操作。**限时暂停**三档：30 分钟、2 小时、到重启，到期自动恢复，「到重启」不写盘、重启就恢复；连不上数据库、模型读不到密码时优先用这个。

**「关闭保护」是持久关闭**，跟暂停不同：点一下先弹确认框，确认后状态写进 `pause.json`，**重启也不会自动恢复**，只有再点「开启保护」才恢复。关闭期间所有脱敏停止，明文直接进入模型上下文与日志，状态条变红并常驻提示。`resume` 和限时暂停都不会误解除这个状态。

**模型怎么用凭据。** 它拿不到明文。要连库或者调接口时让它导出：

```
sensitive_guard_export(<SG_xxx>)   明文写到 0600 文件，返回路径
命令里用 $(cat /那个/路径)          明文不进上下文
```

工具只有两个。`sensitive_guard_status` 看状态和条目元数据，不含明文，连前 8 位预览都不返回。`sensitive_guard_export` 负责导出，文件 15 分钟后过期。

常被当成 bug 的一点：模型读 `application.yml` 时看到的是占位符，拿它去连库必然失败。要么让它先导出，要么临时点个暂停。

## 工作原理

代号里那 12 位十六进制是 `HMAC-SHA256(vault.key, 明文)` 的前缀。密钥只在本机，所以拿到代号的人没法靠穷举短密码反推；同一个密钥每次仍然得到同一个代号。0.3.4 及更早用的是 `sha256(明文)` 前缀，短密码可以离线猜出来，升级后旧代号仍保留可解锁，新捕获一律换成新算法。

### 它往宿主里注册了什么

DSH 插件分 host 端和客户端两半，这个插件两半都占：host 端抓数据、管保管库、开接口；客户端加设置页和对话里的胶囊。

| 注册点 | 端 | 作用 |
| --- | --- | --- |
| `agent/pre-step` | host 钩子 | 用户输入进上下文前脱敏 |
| `tools/post-execute` | host 钩子 | 工具结果进上下文前脱敏 |
| `llm/stream` | host 钩子 | 出网的流式文本兜底清洗 |
| `sensitive_guard_status`、`sensitive_guard_export` | host 工具 | 查状态；把明文导出成 0600 临时文件 |
| `/guard/vault`、`/guard/reveal`、`/guard/settings`、`/guard/rules`、`/guard/entries` | HTTP 路由 | 设置页取数、揭示明文、暂停/关闭保护、规则清单与开关、手动录入敏感数据 |
| `settings.section` | 客户端 slot | 设置页里的「敏感保护」 |
| `conversation.user.text.node` | 客户端 slot | 对话里的锁形胶囊 |

前提只要 `tools` 一个。`webServer` 不存在时脱敏照常工作，只是设置页和揭示用不了。

## 数据在哪

三处是分开的。

| | 内容 |
| --- | --- |
| 模型上下文 | `<SG_1e62c5fe7944>`，HMAC 前缀，离线不可反推 |
| 磁盘 | `v1:iv:tag:密文`，AES-256-GCM，密钥在 `vault.key` |
| 屏幕 | 代号加锁，点开才向本机要明文 |

拦截点有两个：用户输入走 `agent/pre-step`，工具结果走 `tools/post-execute`。另外 `llm/stream` 会洗一遍出网的流式文本做兜底，只处理 `text-delta` 和 `reasoning-delta`，`tool-call-delta` 放过，否则工具参数会变成占位符。按字段名判断的部分只在前两个入口生效，模型自己写出来的示例 JSON 不会被打码。

## 认得出什么

**系统规则库。** 内置 221 条来自 [gitleaks](https://github.com/gitleaks/gitleaks) 的厂商规则（1Password、Adobe、Adafruit、Age、AWS、GCP、Azure、Stripe、Slack 等，MIT 许可，见 `NOTICE`）。每条都带关键词预筛、正则和可选熵值阈值，命中后才会去跑正则，不会 221 条正则全量扫一遍。默认开 207 条高置信规则；10 条「近似转换」和 4 条宽松规则默认关，在「自动检测规则」标签里自己开。上游还有 1 条 `pkcs12-file` 是按文件名 `.p12`/`.pfx` 判定的，文本脱敏用不上，规则页里标为「不适用」。规则数据由 `scripts/build-gitleaks.mjs` 从上游 TOML 转换生成，升级时重跑即可。

厂商前缀：`sk-`、`sk_`、`ghp_`、`glpat-`、`npm_`、`hf_`、`AKIA`、`ASIA`、`xox*-`、`AIza`、`whsec_`、`SG.`。PEM 私钥块、JWT、`Bearer` 令牌。

赋值和环境变量：`password=`、`secret:`、`api_key:`、`SECRET_KEY=`、`DB_PASSWORD=`。

**JSON 和结构化数据。** 工具读 `.env`、`cat config.json` 返回的常常是一整段 JSON，`{"password": "Abc!23456"}` 这种值没有厂商前缀，只看值形状认不出来。现在只要字段名是 `password`、`passwd`、`pwd`、`token`、`credential`、`api_key`、`db_pass`、`dsn`、`connection_string` 这类（含下划线、连字符、驼峰变体），值一律换代号，**键名、层级和别的值都不动**。已经解析成对象的工具结果同样处理。

示例和占位不遮：`your_password_here`、`${DB_PASS}`、`<your-token>`、`changeme`，以及 `password_policy`、`token_count` 这种只是描述字段的名字。模型输出里的示例 JSON 不走这条规则。

中文说法：`数据库密码是…`、`我的 token 是…`。中文语境的密码从 6 位起就拦（`我的密码是 123456`），因为 6 位数字密码很常见；英文和 `key=value` 形式从 8 位起，否则 `the secret is hidden` 里的 `hidden` 会被当成密码。句尾的语气词（`吗`/`呢`/`吧`）和标点会留在占位符外面，`我的密码是123456吗` 遮的是 `123456`，`吗` 原样保留。

连接串：`mysql://user:pass@host`、`postgresql://…`、JDBC 参数里的 `password=`、`X-Api-Key:`。

命令行：`mysql -uroot -pabc12345`、`redis-cli -a xxx`。只认这几个客户端，`docker run -p 8080:80` 不会被误伤。

被换行打断的 key 也认：从网页、截图或终端里粘贴时，`sk-proj-…` 常被插进 `\r`、`\n` 或 `\r\n`（`\r` 在界面上看着仍是同一行）。这类会按跨行匹配，把两段拼回完整值再入库，占位符与不换行时完全相同。

**可选的熵值检测，默认关闭。** `rules.json` 里加 `"entropy": true` 才会开。它抓的是没有前缀的随机串，但只对 base64 或混合字符集有用（熵约 4.8 到 5.0 bits/char）。纯 hex 串的上限就是 4.0，永远够不到 4.5 的默认阈值，所以 `8f3a9b2c…` 这种开了也抓不到；把阈值降到 3.9 又会误伤英文长句。另外 base64 图片、commit hash、UUID 都会被判成高熵。

剩下的边界：自研格式的凭据可以用设置页「添加敏感数据」按字面量记住（明文加密进保管库），或往 `extraRules` 加正则；二进制和图片里的、被 base64 或 hex 二次编码搬运过的、JSON 里值写成数字而不是字符串的，仍然抓不到。

## 配置

`<数据目录>/rules.json`，存盘后两秒内生效，不用重启。Windows 下是 `%USERPROFILE%\.dsh\sensitive-guard\`，Linux 下是 `~/.dsh/sensitive-guard/`。

```json
{
  "extraRules": [
    { "id": "my-internal", "pattern": "X-WX-Token:\\s*([A-Za-z0-9]{20,})", "flags": "i", "group": 1 }
  ],
  "disabled": ["jwt"],
  "enabledRules": [],
  "outboundScrub": true,
  "entropy": false,
  "entropyThreshold": 4.5,
  "allowCidrs": ["192.168.0.0/16"]
}
```

`group` 是要遮挡的捕获组序号，0 表示整个匹配。自定义正则的性能自己负责，别写 `(a+)+`、`(.*)*` 这类结构，它跑在同步钩子里，回溯爆炸会卡住宿主。

`disabled` 里写规则 id 可以关掉单条默认开的规则；`enabledRules` 里写 id 可以打开一条默认关的规则。设置页的开关就是维护这两个列表，不用手改文件。`outboundScrub: false` 会关掉出网补洗。

`allowCidrs` 默认是空数组，意思是只认本机。它管的是 HTTP 接口，下一节细说。

## 从别的机器访问

桌面版不用管这节。五个 HTTP 接口默认只接受本机回环，浏览器和 dsh 在同一台机器上，天然满足。

只有一种情况会碰到：dsh 以 `--host 0.0.0.0` 或 `--host 192.168.x.x` 启动，你又从另一台机器的浏览器打开。这时来源不是回环，接口会拒。两个办法：

一是在服务所在那台机器的浏览器里打开 `127.0.0.1:3080`，不用改任何配置。

二是放行网段，在数据目录的 `rules.json` 里加一行：

```json
{ "allowCidrs": ["192.168.0.0/16"] }
```

存盘两秒生效。设置页顶栏会出现橙色提示，说明当前是从局域网进来的。

没配的时候页面不会白屏，会降级成只读：能看到有哪些条目、什么类型、什么时候入库、命中几次，看不到值，也看不到 8 位预览。顶部给一张说明卡，写着当前地址和可以直接抄的配置，网段按你的来源地址算好了。

放行之后除了网段匹配，还有三道检查，都不用配。Host 头必须是 IP 字面量，防 DNS rebinding，因为 rebinding 需要一个域名，而 Origin 和 Host 会一起被伪造，只靠同源校验分不出来。POST 必须是 `application/json`，这样跨站的 `text/plain` 表单发不进来，服务端也不应答 CORS 预检。最后 Origin 必须和 Host 同源。

开放网段意味着这个网段里任何设备都能读到完整明文，不只是预览。只在可信内网开，用完把这行删掉。没做登录是因为加一套认证会让点小锁多两步，不如把网段收窄。

## HTTP 接口

五个路由，默认只接受本机回环。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/guard/vault` | 面板数据，含 8 位预览和 `access` 当前级别；未授权来源返回 `restricted: true` 的只读版，不含预览和审计 |
| POST | `/guard/reveal` | `{placeholder}` 换 `{plaintext, body, prefix}`；未授权 403 |
| GET | `/guard/settings` | `{off, paused, untilRestart, until, remainingMs}`；`off` 为持久关闭时 `remainingMs` 为 `null`；未授权 403 |
| POST | `/guard/settings` | `{action:"pause", minutes:30}`、`{action:"pause", untilRestart:true}`、`{action:"resume"}` 清限时暂停；`{action:"disable"}` 持久关闭（写盘、重启不恢复）、`{action:"enable"}` 才重新开启；未授权 403 |
| GET | `/guard/rules` | 规则清单（名称、来源、检测器标签、分级、当前开关）、总数、跳过项；未授权 403 |
| POST | `/guard/rules` | `{id, enabled}` 切换单条规则；写 `disabled` / `enabledRules`；未授权 403 |
| POST | `/guard/entries` | `{action:"add", name, plaintext, kind}` 手动录入，或 `{action:"delete", placeholder}` 删除；明文只进加密保管库；未授权 403 |

## 已知限制

1. 对话里的胶囊只覆盖用户消息，原因见「日常怎么用」。
2. 不做出口改写。平台的 `tools/pre-execute` 只有 allow、deny、cancel、ask 四个动作，没有改参数的挂点，所以用凭据只能走导出文件。
3. 保管库防的是误读和落盘明文，不防已经拿到你账户权限的人。加密是 AES-256-GCM，密钥文件在 Windows 上用 `icacls` 收紧到当前账户。
4. 历史会话不受保护。`pre-step` 在宿主把用户原文写进日志之后才执行，`session/event` 又只是个观察者，插件没有机会在落盘前改。旧会话里的明文还在磁盘上，那批密钥该轮换。
5. `exports/` 下是唯一落盘的明文，15 分钟后在下次导出时清理。
6. 保管库最多留 500 条，超出按最后命中时间淘汰。
7. 保管库坏掉时会放行，保证对话不中断，但会计数，在 `sensitive_guard_status` 里能看到 `failOpen`。
8. 单条文本只扫前 200000 字符。钩子是同步跑的，防止自定义正则的回溯拖死宿主，代价是超长文本尾部不遮挡。
9. `allowCidrs` 建立在「网段可信」这个假设上。它挡 CSRF 和 DNS rebinding，不挡网段内的主动攻击者。别写 `0.0.0.0/0`，那个值会被拒绝并记进 `rules.error`。
10. 未授权来源仍然能读到元数据：有哪些条目、什么规则、什么时候入库、命中几次。这是为了让设置页能自我解释，代价是同网段的人能推断出「这里有 12 条凭据、分别是钥匙密码令牌」，但拿不到值。
11. 宿主是 fail-fast 的，客户端 entry 在模块顶层抛错会让整个应用起不来。`apply` 已经整体兜底，顶层风险消不掉。
12. 0.3.4 及更早的占位符是 `sha256(明文)` 前缀，短密码可以离线反推。升级后新捕获一律用 HMAC，旧代号为了兼容仍留在 `vault.json` 的 `aliases` 里，所以旧会话照样点得开；但**已经写进历史会话日志的旧代号改不了**，那批短密码该轮换还得轮换。
13. 系统规则来自 gitleaks：10 条含 Go 专有 `(?-i:…)` 作用域标志的规则转成 JS 后会略微变宽松，标为「近似转换」并默认关；`pkcs12-file` 按文件名判定，文本脱敏用不上，未接入。规则数据按 MIT 许可随包分发，声明在 `NOTICE`。
14. 手动录入的条目固定在保管库里（`pinned`），不参与 500 条上限淘汰。明文只在加密的 `vault.json`，运行时解密到内存做字面量匹配，**不写 `rules.json`**；但仍然防不住已经拿到本机账户权限的人。

## 卸载和故障

正常卸载：编辑 `~/.dsh/profiles/<profile>/package.json`，删掉 `dependencies` 里的 `"dsh-sensitive-guard": "link:…"`，以及 `dsh.profile.bundles` 数组里的 `"dsh-sensitive-guard"`，重开应用。

如果应用打不开了，日志里是 `web boot: N entry did not activate` 加 `dsh-sensitive-guard: failed`，先结束残留进程：

```
taskkill /F /IM "DeepSeek Harness.exe"
```

再按上面的步骤摘掉依赖。崩溃日志在 `%APPDATA%\@deepseek-ai\dsh-desktop\logs\crash-*-web-boot.log`。

`inline reveal:` 那行的取值：`ok` 正常，`waiting` 还在等 `uiConversation` 服务，`no-service` 拿不到服务，`matcher-failed` 规则注册被拒，`renderer-failed` 渲染器注册被拒。

数据目录在 `$DSH_PROFILE_DIR/sensitive-guard/`，包含 `vault.json`、`vault.key`、`pause.json`（`until` 限时暂停 + `off` 持久关闭）、`rules.json`、`exports/`。没设这个变量时回落到 `$DSH_HOME` 下。

## 开发

```bash
node test.mjs                                  # 离线自测
node scripts/build-gitleaks.mjs                # 从上游重新生成规则数据
node scripts/build-gitleaks.mjs ./gitleaks.toml
```

160 项离线自测，用临时目录，不碰真实保管库。包含 0.3.x 旧代号升级演练、两个设置页标签与添加弹窗（含自定义分类）、列表行与复制按钮、关闭保护确认弹窗与 star 链接的渲染冒烟测试、221 条规则的编译与分级校验、逐条熵值/开关/手动录入回归、一次用新进程模拟重启验证持久关闭仍然生效，以及 HTTP 路由的宿主准入拦截与 fail-closed、工具 schema 校验。

| 文件 | 作用 |
| --- | --- |
| `index.js` | host 端：三条钩子、保管库、两个工具、五条路由 |
| `client.js` | 客户端：两个设置页标签、规则页（搜索/筛选/分页/开关）、添加敏感数据弹窗（含自定义分类）、对话内胶囊 |
| `rules/gitleaks.json` | 从 gitleaks TOML 转换来的 221 条规则（MIT，见 `NOTICE`） |
| `scripts/build-gitleaks.mjs` | 规则转换脚本，负责 Go/RE2 → JS 语法降级与分级 |
| `test.mjs` | 自测 |
| `CHANGELOG.md` | 变更记录 |
| `locale/` | 插件市场用的中英元数据 |

GitHub Actions 在 ubuntu 和 windows 上跑 node 18、20、22 三个版本。许可证 MIT。

---

如果它帮你挡掉过一次不该进上下文的密钥，给个 star 是最直接的帮助：[⭐ star](https://github.com/wangxy496/dsh-sensitive-guard/stargazers)

遇到不认的凭据格式，[提个 issue](https://github.com/wangxy496/dsh-sensitive-guard/issues)，带上脱敏后的样例，规则可以按厂商补。
