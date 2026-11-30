# B.2 — 威胁模型矩阵

**检索截止**：2026-11-30；W-ID 见 `primary-source-index.md`。
**符号**：`Y`=明确抵御并有证据；`P`=部分/条件下抵御；`N`=明确不抵御或 out of scope；`?`=证据不足。
**注意**：本矩阵判断的是各工作自身威胁模型，不是我对系统总体安全性的背书。`ABSTRACT_ONLY` 工作的 `?` 不得解释为“已证实不支持”。

| 工作 | 恶意 Agent | 恶意工具适配器 | 恶意 DB 代理 | 恶意 DB 服务商 | 被攻陷 TEE | 恶意授权发行者 | 恶意验证者 | 信任谁 / 保护谁 / 无法抵御谁 |
|---|---|---|---|---|---|---|---|---|
| **W1 ZKSQL** | ? | N(W1 无该角色) | P(W1 §4 UC 恶意 P) | P(W1 §4 UC 恶意 P) | N/A | N(W1 无授权者) | Y(W1 §4 UC 恶意 V) | 信任数据承诺的设置；保护客户端免受恶意数据所有者；不证明数据真实来源、Agent 授权或运行时执行 |
| **W2 PoneglyphDB** | ? | N(W2 无该角色) | P(W2 §3.3 假 DB/错误处理) | P(W2 §3.3) | N/A | N(W2 §3.3 访问控制外部组合) | P(W2 §3.3 客户端套取额外数据) | 信任 auditor 与承诺真实性；保护查询响应完整性；不证明 Agent 身份/策略版本，不允许数据更新 |
| **W3 TruthTable** | ? | ? | P(W3 摘要：不诚实 prover) | P(W3 摘要) | N/A | ? | ? | 信任数据所有者正确承诺；保护 verifier 指定查询的正确执行；数据 provenance、授权与 Agent 绑定摘要无证据 |
| **W5 VeriDB** | ? | ? | P(W5 §1：不可信内存但 enclave 可信) | P(W5 §1) | N(W5 §2.1：信任 enclave) | ? | ? | 信任 SGX enclave 与加载库；保护查询引擎/内存完整性；侧信道、App 层授权、供应链 UNKNOWN |
| **W7 CorrectDB** | P(W7 §4：访问控制可在 SCPU) | ? | P(W7 §2.3/§5：SCPU 内验证) | P(W7 §2.3) | N(W7 §2.3：信任 tamper-resistant SCPU) | ? | P(W7 §5.6：nonce 防重放) | 信任 SCPU 防篡改；保护查询结果正确/完整和防重放；不绑定 Agent 委托/策略版本，不隐藏查询 |
| **W8/W9 ADS** | ? | ? | Y(W8 Abstract; W9 Abstract 不信任 prover) | Y(W8/W9) | N/A | N(W8/W9 无授权者) | ? | 信任数据所有者生成的认证摘要；保护结果真实性；不证明发起者权限 |
| **W10 EnclaveDB** | P(W10 §VII：授权用户白名单) | ? | P(W10 §III：恶意 OS 在范围) | P(W10 §III) | N(W10 §III：信任处理器/代码正确) | ? | P(W10 §VII：远程证明给 client) | 信任处理器、enclave 代码与 trusted kernel；保护 DB 机密性/完整性、replay/fork；不抵御侧信道/DoS，动态授权为未来工作 |
| **W11 Cipherbase** | N(W11 §III：honest-but-curious) | N(W11 §III) | N(W11 §III) | N(W11 §III) | N(W11：信任 FPGA TM) | ? | ? | 信任可信模块与被动对手；保护数据机密性；不主动抵抗篡改、访问模式泄露 |
| **W12 Data Agents** | Y(W12 §4–5：系统层面攻击成功) | Y(W12 §4.3/§5.2：工具链风险) | Y(W12 §4.3 V7：共享 DB 账号) | ? | N/A | ? | ? | 诊断性：暴露调用链、共享账号、策略遗忘、组合泄漏；不提供密码学防护 |
| **W13 Authz assurance** | Y(W13 §5/§7：执行语义差异) | Y(W13 §1：PDP/PEP/执行器可不同) | P(W13 §8：资源侧观察点) | ? | ? | N(W13 §8：无可评估 revocation) | ? | 诊断性：最终状态不等于授权正确；缺 delegation containment 与可评估撤销证据 |
| **W14 CVA** | P(W14 §5.2：principal/request binding) | N(W14 §4.5：runtime binding Open) | N(W14 §4.5) | N(W14 §4.5) | ? | P(W14 §5.2：授权方签名/证明) | P(W14 §5.2：验证方验证 proof) | 信任证明系统与网关部分；保护授权关系；不证明运行时执行同一请求，明确 Open |
| **W15 AgentCap** | P(W15 §3：工具边界验证) | P(W15 §3：MCP wrapper) | N(W15：无 DB 执行端) | N(W15) | N/A | P(W15：短时能力令牌) | ? | 信任网关/token 发行；保护工具调用边界；不证明 DB 查询结果或真实外部效果 |
| **W19 NiyamAI** | P(W19 §3.1：策略证明后执行) | P(W19 摘要：proof gate) | N(W19：无 DB 查询证明) | N(W19) | ? | P(W19：Intent Contract 承诺) | ? | 信任执行器确实在 proof 后执行；保护策略评估正确；不证明数据库执行结果 |
| **W21 V3DB** | ? | ? | Y(W21 §1：stale snapshot/ranking bias) | Y(W21) | N/A | N(W21 无授权者) | ? | 信任承诺快照与发布语义；保护向量查询正确性/快照一致性；无 Agent 授权 |
| **W24 VET** | P(W24 Abstract：AID 配置) | P(W24 Abstract：组合执行轨迹) | ? | ? | P(W24：支持 TEE 但信任其假设) | ? | P(W24：可验证披露) | 信任 AID 与证明系统组合；保护输出符合声明配置；明确缺 freshness，恶意 host 可偏置披露 |
| **W25 Governing Dynamic Capabilities** | P(W25 Def.1 G1) | P(W25 Def.1 G2) | ? | ? | P(W25 §4.1：TEE 满足 G2 不满足 G1/G3) | N(W25：动态能力变更需再授权) | ? | 信任能力绑定与 TEE/SNARK 假设；保护能力完整性、行为可验证、审计；不证明 DB 查询结果 |
| **W26 Actions with Receipts** | ? | P(W26 摘要：执行前缀绑定) | ? | ? | ? | N(W26 无授权证明) | ? | 信任 claim/source/execution 绑定机制；保护审计可重放性；不证明授权策略或 SQL 正确性 |
| **W32 MtDB** | P(W32：owner 策略在 SGX 改写查询) | ? | P(W32：SGX 内执行) | P(W32) | N(W32：信任 SGX) | P(W32：owner-defined policy) | ? | 信任 SGX；保护策略随查询执行；不是对外可验证密码学联合证明 |
| **W40 PostgreSQL RLS** | P(W40 §5.10：逐行策略) | ? | P(W40：DB backend 强制) | N(W40：信任 DB 实例/DBA) | N/A | P(W40：DB 用户/角色) | ? | 信任 DB 实例与会话身份传播；保护行/列访问强制；共享账号使真实用户不可见（W12 V7） |

---

## 1. 每类对手的横向判断

### 恶意 Agent
- 工具边界方案（W15/W18/W19）有能力/参数级检查。
- DB 执行端方案（W40）依赖 DB 会话身份；若 Data Agent 使用共享账号（W12 V7），真实用户不可见。
- ZK 查询证明系统（W1/W2/W3）通常把查询视为验证者提交，不建模恶意 Agent。

### 恶意工具适配器 / 服务代理
- AgentCap/NiyamAI/ScopeGate 在工具边界做门控，但不证明数据库执行结果。
- B.1.1 已实证：合法密钥签自洽回执可绕过签名回执检查；该攻击类别未被 W1/W2/W3 的证明者/验证者模型覆盖。

### 恶意 DB 代理 / DB 服务商
- ZKSQL/PoneglyphDB/TruthTable/ADS/vSQL 主要解决这一对手：结果相对承诺库的正确性/完整性。
- 但它们不验证发起查询的 Agent 是否被授权，也不验证实际查询是否是被授权查询。

### 被攻陷 TEE
- EnclaveDB/Cipherbase/VeriDB/MtDB 都把硬件/代码正确性作为信任根；被攻陷 TEE 不在其防护范围（EnclaveDB 明确信任处理器与 enclave 代码）。
- 因此 TEE 方案适合资源侧授权，但不是“无需信任硬件”的密码学证明。

### 恶意授权发行者
- CVA 验证授权方证明/签名所承诺的属性，但若授权方本身被攻陷并签发错误授权，证明只能反映被证明关系，不能定义组织真实意图。
- RLS/ABAC 依赖角色/属性管理正确；NIST SP 800-162 只是框架。

### 恶意验证者
- ZKSQL 有 UC 恶意 V 模型；PoneglyphDB 讨论客户端套取额外数据；多数 Agent/DB 方案不建模恶意验证者。
- 若查询必须公开给验证者，验证者天然看到查询细节；隐私目标需明确排除该验证者模型。

---

## 2. 对本阶段候选问题的影响

- 单纯让“恶意 DB 服务商返回错误结果”不成立：W1/W2/W3/W6/W7/W8/W9/W21 已覆盖。
- 单纯让“Agent 网关前置授权”不成立：W14/W15/W18/W19/W40 已覆盖，且 W40 在 DB 执行端强制。
- 剩下的窄带是：恶意工具代理/DB 代理在拥有合法能力/回执密钥时，把**实际执行查询**替换成另一个查询，同时让验证者在不掌握完整查询/身份/策略的情况下仍可验证“授权与执行是同一实例”。这需要跨 A/B/C 的联合证据，而非单点防护。
