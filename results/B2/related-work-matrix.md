# B.2 — 相关工作七维对比矩阵

**检索截止**：2026-11-30
**证据 ID**：见 `primary-source-index.md`。
**判定口径**：
- `YES`：论文明确实现并有正文/官方证据。
- `PARTIAL`：只覆盖部分条件、依赖外部机制、或仅在摘要级声明。
- `NO`：论文明确不支持，或其威胁模型把该能力放在范围外。
- `UNKNOWN`：证据不足；标 `ABSTRACT_ONLY` 的工作不得据摘要强判 NO。

**三个命题**：
- **A = Authorization correctness**：该 Agent/主体是否有权执行该查询。
- **B = Query execution correctness**：结果是否是指定查询在承诺/认证数据库上的正确执行。
- **C = Authorization–execution binding**：实际执行的查询/结果是否就是被授权的那个查询/上下文/策略版本/会话产生的。

矩阵列 2 对应 B，列 3 对应 A，列 4 对应 C。三者不得互相替代。

---

## 1. 主矩阵

| 方案 | 查询正确性（B） | 授权策略验证（A） | 授权与执行绑定（C） | 隐私保护 | 恶意执行者 | 数据快照 / freshness |
|---|---|---|---|---|---|---|
| **W1 ZKSQL** | YES（W1 §3.1 p.1807；Thms 4.1–4.2 pp.1810–1811） | NO（W1 全文无授权/Agent 机制） | NO（W1 §3：查询由 V 提交且公开） | PARTIAL（W1 §1：隐藏数据元组，查询/DAG/答案公开） | YES（W1 §4：UC 安全，恶意 P/V） | NO（W1 §3.1：setup 后不可改 D；无更新协议） |
| **W2 PoneglyphDB** | YES（W2 §3.4 p.5；§5.4 Table 4 p.13） | PARTIAL（W2 §3.3：P 决定回答；访问控制需外部组合） | NO（W2 §1/§3.1：客户端发查询，P 决定是否答；无 Agent 绑定） | PARTIAL（W2 §3.3：隐藏原始数据，查询结构可见） | YES（W2 §3.3：假 DB / 错误处理查询） | NO（W2 §3.3：Merkle 更新仅 future work） |
| **W3 TruthTable** | PARTIAL（W3 摘要：verifier 指定查询的正确执行；全文未取得） | UNKNOWN（W3 摘要无授权机制） | UNKNOWN（W3 摘要为 verifier's query，无 Agent 绑定） | UNKNOWN（W3 摘要未说明查询隐藏） | UNKNOWN（W3 摘要级） | UNKNOWN（W3 摘要级） |
| **W4 zkQuery** | PARTIAL（W4 摘要：任意查询公开验证） | UNKNOWN（W4 摘要） | UNKNOWN（W4 摘要） | PARTIAL（W4 摘要：ZK confidentiality，隐藏对象未核实） | UNKNOWN（W4 摘要） | UNKNOWN（W4 摘要） |
| **W5 VeriDB** | PARTIAL（W5 §1 p.2182：enclave 查询引擎 + 内存完整性） | UNKNOWN（W5 §1–2.2 未见客户端授权绑定） | UNKNOWN（W5 核查范围未见） | PARTIAL（W5 §2.1：SGX 隔离；查询内容可见性 UNKNOWN） | PARTIAL（W5 §2.1：依赖 SGX；恶意宿主在模型内） | PARTIAL（W5 §1：write-read consistent memory；§4 未逐字核） |
| **W6 vSQL** | PARTIAL（W6 摘要/§I.A p.863：动态库任意 SQL 验证） | UNKNOWN（W6 摘要无授权） | UNKNOWN（W6 摘要无执行代理绑定） | NO（W6 摘要：公开可验证，隐私非目标） | PARTIAL（W6 摘要：不信任外包服务器） | PARTIAL（W6 §I.A：更新返回新 digest，细节 UNKNOWN） |
| **W7 CorrectDB** | YES（W7 §2.2/§3/§5.2–5.5：正确性+完整性+VO） | PARTIAL（W7 §4：访问控制可在 SCPU 内执行，但未给策略机制） | PARTIAL（W7 §5.6：`Cid‖Qc‖Nonce` 签名绑定，非 Agent/策略版本） | NO（W7 §3：认证查询验证不隐藏结果/查询） | PARTIAL（W7 §2.3：信任 tamper-resistant SCPU） | YES（W7 §5.6–5.7：nonce + 根哈希刷新） |
| **W8/W9 ADS** | YES（W8 Abstract/Thms 12–14；W9 Lemma 3/4 p.7） | NO（W8/W9 无授权主体） | PARTIAL（W9 p.7：查询自由变量与 digest agreement；无 Agent 授权） | NO（W8/W9：认证而非隐私） | YES（W8/W9：不信任 prover/host） | PARTIAL（W7 §3/§4 转述：更新需重分发根；freshness 弱） |
| **W10 EnclaveDB** | PARTIAL（W10 §I/§V：enclave 查询+日志完整性） | PARTIAL（W10 §VII：公钥白名单 + 预定义存储过程） | PARTIAL（W10 §VII：measurement + 安全通道 + 存储过程；非任意 Agent 委托） | PARTIAL（W10 §I：DB 机密性；侧信道排除） | PARTIAL（W10 §III：恶意 OS 在范围内，侧信道不在） | YES（W10 §III/§V：replay/fork 威胁 + 日志协议） |
| **W11 Cipherbase** | UNKNOWN（W11 §III：偏机密性，完整性 UNKNOWN） | UNKNOWN（W11 威胁模型 honest-but-curious） | UNKNOWN（W11 无授权绑定） | PARTIAL（W11 §I/§III：数据机密性但访问模式泄露） | NO（W11 §III：不抵抗主动篡改） | UNKNOWN（W11 未见证据） |
| **W14 CVA** | NO（W14 §4.5：无 DB 查询证明） | YES（W14 §1 Eq.8/§5.2：principal/request/context/policy 绑定） | NO（W14 §4.5/§5.3：runtime execution binding = Open） | PARTIAL（W14 §5.2：属性隐藏；PoC 无完整 context binding） | NO（W14 §7：网关部分可信，无恶意执行证据） | PARTIAL（W14 §5.2：freshness 在网关侧） |
| **W15 AgentCap** | NO（W15 无 DB 查询结果证明） | YES（W15 §3/Fig.1：短时预算能力令牌、参数 provenance） | PARTIAL（W15 §3：工具边界验证；无执行收据） | NO（W15：token 内容可见） | PARTIAL（W15：防提示注入到工具边界，信任 MCP/工具） | PARTIAL（W15：TTL/budget；非 DB 快照） |
| **W19 NiyamAI** | NO（W19 §3.1：无查询结果证明） | YES（W19 §3.1：Intent Contract + ZK 策略评估证明） | PARTIAL（W19 摘要：proof 通过后才执行，是前置门控） | PARTIAL（W19：策略分类证明，query 隐私 UNKNOWN） | PARTIAL（W19：执行前门控，信任执行器） | NO（W19：无 DB 状态机制） |
| **W21 V3DB** | YES（W21 摘要：承诺快照上的向量查询结果证明） | NO（W21 无授权策略） | PARTIAL（W21 §1：快照承诺/版本绑定，防 stale snapshot；无 Agent 绑定） | PARTIAL（W21：向量数据与结果隐私，查询细节 UNKNOWN） | YES（W21 §1：审计对抗 stale/ranking bias） | YES（W21 摘要/§1：committed snapshots + audit-on-demand） |
| **W24 VET** | NO（W24 无 DB 查询证明） | PARTIAL（W24 Abstract：AID 声明配置） | PARTIAL（W24 Abstract/§10：组合执行轨迹，无 freshness） | PARTIAL（W24：可选择披露，恶意 host 可偏置披露） | PARTIAL（W24：TEE/SNARK/Web proofs 组合） | NO（W24 §10：明确缺 freshness） |
| **W25 Governing Dynamic Capabilities** | NO（W25 无 DB 查询正确性） | PARTIAL（W25 Def.1 G1：能力完整性） | PARTIAL（W25 Def.1 G2/G3：行为验证 + 审计账本） | PARTIAL（W25 §4.10：DV-SNARK 贡献隐私） | PARTIAL（W25 §4.1：TEE 满足 G2 但不满足 G1/G3） | UNKNOWN（W25 未见 DB 快照） |
| **W26 Actions with Receipts** | NO（W26 摘要：无查询证明） | NO（W26 摘要：无策略授权证明） | PARTIAL（W26 摘要：claim/source/prefix/version/access 联合绑定） | UNKNOWN（W26 摘要） | PARTIAL（W26 摘要：1280 次替换检出 1275） | PARTIAL（W26：source version/access state；非 DB 快照） |
| **W32 MtDB** | PARTIAL（W32：SGX 完整执行，非对外 ZK 证明） | PARTIAL（W32：owner-defined 策略在 SGX 内改写查询） | PARTIAL（W32：策略子查询与查询合并执行，TEE 结构绑定） | PARTIAL（W32：SGX 机密性） | PARTIAL（W32：信任 SGX；侧信道/供应链 UNKNOWN） | UNKNOWN（W32 未见足够证据） |
| **W40 PostgreSQL RLS / 列权限** | PARTIAL（W40 §5.10：DB 执行端逐行过滤，但不证明外部查询结果） | YES（W40 §5.10：RLS/GRANT 在 DB 内强制） | PARTIAL（W40 §5.10：`current_user`/连接属性绑定会话，非 Agent 委托/策略版本） | NO（W40：访问控制不隐藏查询/结果） | PARTIAL（W40：抵抗绕过策略的查询；信任 DBA/DB 实例） | PARTIAL（W40：会话策略，非密码学快照承诺） |

---

## 2. 关键观察

1. **B 线成熟**：W1/W2 全文已证明“查询在承诺库上的正确执行”；W3 摘要显示 2026 年已经相当实用（17/22 TPC-H、55 s/32 ms/24 kB）。因此“证明 SQL 正确执行”不是可claim的空白。
2. **A 线成熟**：W14/W15/W19/W40 分别覆盖 ZK 授权证明、工具边界能力、执行前策略证明与数据库执行端 RLS/ABAC。
3. **C 线部分覆盖但分散**：W10/W32 在 TEE 内结构性绑定策略与查询；W7 绑定 `Cid‖Qc‖Nonce`；W24/W25/W26 绑定执行轨迹/收据；W14 明确把 runtime execution binding 列为 Open。
4. **未发现完整 A+B+C**：没有任何工作同时给出“Agent 授权正确性 + 查询结果正确性 + 二者在同一隐藏证据中的密码学绑定”，尤其在 verifier 不获知完整查询、身份与策略属性时。
5. **最危险的简单组合**：若查询公开、验证者就是查询指定者，那么把 policy hash/授权 token 加入 W1/W2/W3 的公开输入可能足够；这种情况下不构成实质贡献。该风险见 `falsification-analysis.md`。

---

## 3. 证据强度说明

- 标 `YES` 的 W1/W2/W7/W9/W10/W14/W15/W40 均为全文或官方文档核查。
- W3/W4/W6/W20/W22/W23/W26/W27/W28/W29/W33/W34/W36 为 `ABSTRACT_ONLY`；其矩阵格多为 PARTIAL/UNKNOWN，不用于强 NO 判断。
- W5 为有限全文核查；W12/W13 是安全综述/实证分析，不是密码学方案，因此其主要作用是界定威胁与观察点，不作为 B 线能力证据。
