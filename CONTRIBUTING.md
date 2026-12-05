# 贡献指南

欢迎提 issue 和 PR。这个插件保护的是凭据，所以改动以「不泄露明文、不引入跨站可达面」为第一原则。

## 提 issue

描述现象、触发条件和环境（DSH 版本、模型端点、操作系统）。如果涉及脱敏失效或路由越权，请不要在 issue 里贴真实密钥——用占位符或明显伪造的样例。

## 提 PR

1. Fork 本仓库，从 `main` 开一个分支（如 `fix/xxx` 或 `feat/xxx`）。
2. 改动尽量小，一个 PR 只做一件事。
3. **本地跑通自测**：

   ```bash
   npm test          # 等价于 node test.mjs
   ```

   自测完全离线，用临时目录，不会碰你真实的保管库。当前约 160 项，覆盖钩子、工具、五条路由与规则校验。新增行为请补断言，不要只改实现。

4. **注意改动范围**：
   - `index.js` 是宿主端：钩子、保管库、两个工具、五条 HTTP 路由。路由必须走 `guard()`，它先过 DSH 宿主准入（`connection.requestRejection` / `connection.admit`），再做回环/Host 字面量/同源/JSON 校验。新路由不要绕过它。
   - `client.js` 是浏览器端：设置页、规则页、对话内胶囊。界面文案走 `locale/` 字典，别硬编码中文或英文。
   - `rules/gitleaks.json` 由 `scripts/build-gitleaks.mjs` 从上游生成，不要手改；要加规则先改生成逻辑或上游 TOML。
   - 涉及版本号时同步更新 `package.json` 的 `version` 与 `CHANGELOG.md`；不要把明文、密钥或个人本地路径写进代码、测试或提交说明。

5. 提交信息说明原因。**PR 描述是给审核者看的技术说明，只写三件事：改了什么、为什么这样更好、怎么验证。** 不写运营动机（点击率、排名、转化这类内部想法），不写「这样改审核会满意」之类的话，不写对对方仓库代码或客户端的逆向分析——内心戏一旦进了公开文本就成了把柄。这条同样适用于 awesome-dsh-plugin 等外部仓库的 PR。CI 会在 Ubuntu / Windows × Node 18 / 20 / 22 六个组合上跑 `node test.mjs`，全绿才合并。

6. `main` 有分支保护：不要求审批人数，但合并前把所有对话标记为已解决。合并方式用 squash，保持历史干净。

## 发版（维护者）

1. 确认 `package.json` 版本与 `CHANGELOG.md` 已更新，本地 `npm test` 通过。
2. 提 PR 合并到 `main`，squash 合并。
3. 在合并后的 commit 上打 annotated tag 并推送：

   ```bash
   git tag -a vX.Y.Z <commit> -m "vX.Y.Z — 一句话说明"
   git push origin vX.Y.Z
   ```

4. 创建 GitHub Release，正文用该版本的 CHANGELOG 段落，附安装命令与 Full changelog 链接。
5. 确认 npm 上无同版本号后发布：

   ```bash
   npm view dsh-sensitive-guard@X.Y.Z version   # 应返回 404
   npm publish
   npm view dsh-sensitive-guard@X.Y.Z version   # 确认同步，可能延迟几分钟
   ```

6. 插件市场上的条目在 `awesome-dsh-plugin` 仓库维护；市场显示的版本号由 npm 探测，发版后下次 nightly 刷新会自动更新，无需改市场条目。条目描述若与代码不再一致（例如新增/移除了某个校验），另提 PR 更新描述——描述必须属实。

## 许可证

MIT，见 `LICENSE` 和 `NOTICE`。规则数据来自 gitleaks（MIT）。
