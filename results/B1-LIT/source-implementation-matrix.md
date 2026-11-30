# B.1 — 源码实现矩阵（Agent Execution Binding MVP）

审计基线：`kaikai-cao/agent-exec-binding-mvp` @ `f3048571268642696616d9f38c536d9449106918`（分支 `b1-cva-runtime-binding-audit`，从冻结 main 检出）。
审查方式：只读源码 + 测试文件 + 规格/威胁模型文档。未运行任何程序，未生成任何 proof，未修改任何文件。
行号均为该基线文件的实际行号（`Read` 工具 `cat -n` 口径）。

## 0. 证据分层约定（本次审计全局适用）

| 标记 | 含义 |
|---|---|
| `[S]` | 源码核验：直接读到实现语句 |
| `[T]` | 测试代码：读到断言/测试意图，**未执行**（本阶段不跑测试） |
| `[D]` | 设计/规格文档：作者声明，非已实现证据 |
| `[H]` | 外部哈希/字节复算 |

**核心纪律**：Host 侧 Poseidon/Merkle 计算 ≠ Halo2 电路约束；MockProver 通过 ≠ 真实 ZK proof；签名回执真实性 ≠ 外部执行真实性；`[D]` 规格目标 ≠ 当前实现能力。本报告全程遵守此区分。

---

## 1. 三个 Python 模块：全部是 Ed25519 签名基线（非 ZK）

### 1.1 `agent_exec_binding.py`（642 行）— 单次调用授权

- **文件自述** `[S]` L1-9：`research MVP, not production authorization middleware`；LLM 建模为不可信 ToolCall 生产者；trusted issuer 对 exact request/context/policy version/tool-schema digest 签发 one-use grant。
- **策略检查** `[S]` `Policy.check` L144-185：fail-closed；校验 agent_id/tool_id/resource/operation/tenant；args 必须是闭合 schema `{"fields","where","limit"}`（L158）；字段白名单（L165）；required_filters 不可删改（L176-178）；附加 filter 必须来自 allowlist（L179-184）；limit ≤ max_rows（L171-172）。
- **Grant 载荷** `[S]` `GrantIssuer.issue` L236-249：绑定 `issuer_id, agent_id, policy_id, policy_version, policy_hash, request_hash, context_hash, tool_id, tool_schema_hash, nonce, issued_at, expires_at`。`nonce=secrets.token_hex(24)`（L246），TTL 默认 30s（L227），`expires_at=min(now+ttl, policy.expires_at)`（L235）。Ed25519 签名（L250-252）。
- **审计链** `[S]` `AuditChain` L256-298：签名哈希链，seq + previous_hash + event；离线检测编辑/删除（类注释 L257）；`verify()` 逐条重算 hash 与签名（L278-298）。
- **工具回执** `[S]` `MockFinanceTool.execute` L318-346：receipt 绑定 `status/tool_id/tool_schema_hash/request_hash/policy_hash/context_hash/nonce/output_hash/executed_at`，工具私钥签名（L343-345）。
- **网关验证链** `[S]` `ToolGateway.execute` L387-564：
  - N1 输入快照 L395-436（防 caller 可变 mapping 在签名/检查/执行间换值）；
  - 验签 L438-442；issuer_id L444；principal L446；policy id/version L448；policy_hash L450；request_hash L452；context_hash L454；
  - **schema 绑定取自可信工具适配器** L456-459（`actual_schema_hash = self.tool.SCHEMA_HASH`，非 caller 提供）；
  - 时间窗 L460-463；重新执行 `policy.check` L464-469；
  - N3 nonce 一次性消费 L471-482（加锁 check+consume 原子，L476-480；先消费后执行，crash 需新 grant）；
  - 适配器输入独立快照 L484-496；
  - N2 工具异常 → `OUTCOME_UNKNOWN` 且保留 nonce，不把输出/异常文本写入审计 L498-512；
  - P1 receipt 快照验签 + 8 项绑定 L514-551，失败记 `RECEIPT_INVALID` 并抛错（L544-551）；
  - 审计 `ALLOW_EXECUTED` L553-562。
- **明确的恶意适配器边界** `[S]` L484-488 注释：`This is detection after execution: it cannot prevent side effects of a compromised or faulty tool adapter.`

### 1.2 `plan_batch.py`（481 行）— 计划级签名基线（非 ZK）

- **文件自述** `[S]` L1-10：`deliberately a non-ZK baseline`；trusted authority 检查 private aggregate budget，对 ordered plan Merkle root 签一个 grant；网关验 per-step inclusion + 消费 one-time nullifier。
- **Merkle 树** `[S]` `action_hash` L50-55（domain `0x00` + 4-byte index + canonical_json，index 独立提交）；`parent_hash` L58-61（domain `0x01`）；SHA-256；odd-width duplicate-last（L124）。
- **私有预算** `[S]` `PlanPolicy.aggregate_budget_cents` L198-200 注释：authority 检查但**故意不进 grant payload**；`authorize` L268-286 检查 per-action 与 aggregate；claims L300-314 含 `plan_root/action_count/plan_nonce/principal/tenant/session/tool_schema_hash/issued_at/expires_at/policy_hash`（policy_hash 仅覆盖 public fields L289-299，**不含 aggregate_budget**）。
- **nullifier** `[S]` `step_nullifier` L332-333 = SHA256(`nullifier:v1:` + plan_nonce + `:` + index)。
- **网关** `[S]` `execute_step` L400-481：验签 L414-417；principal/tenant/session/schema L421-430；有效期 L431-434；leaf_count == action_count L435；Merkle inclusion L437；nullifier 一次性 + 顺序 L446-453（**内存 set + lock**）；工具执行 L455-461；receipt 验签 + 绑定 L462-479。
- **持久性边界** `[S]` L444-445 注释：`The lock models an atomic consume-before-execute operation. A real deployment needs durable transactional state shared by all gateways.`

### 1.3 `data_access.py`（581 行）— 非金融数据访问签名基线（非 ZK）

- **文件自述** `[S]` L1-6：`Signed (Ed25519) baseline, not a zero-knowledge implementation`。
- **动作规范化** `[S]` `DataQueryAction` L68-130：resource/filters（equality only）/selected_fields/max_rows；filters 与 fields 按 ID/字典序排序（L99, L117）；max_rows ≤ 2^16-1（L89）。
- **私有策略** `[S]` `DataAccessPolicy` L133-217：`aggregate_row_budget`（L144）；`private_policy_dict()` L202-217 注释 `to be opened to a future ZK prover only`；`policy_commitment` L239-242 = SHA256(domain + 32B salt + canonical_json(private_policy))。
- **签发** `[S]` `authorize` L273-331：检查每步字段/过滤/值/单步上限（L302-306）；reserved_rows ≤ aggregate_row_budget（L307-308）；claims L313-327 含 `policy_commitment/plan_root/action_count/plan_nonce/principal/tenant/session/tool_schema_hash/issued_at/expires_at`——**不含 row budget 与 allowlists**。
- **网关** `[S]` `DataAccessGateway.execute_step` L439-530：验签 L453-456；绑定 L458-477；Merkle inclusion L476；nullifier 一次性 + 顺序 L481-490（内存 set + lock，`Consume before execution ... at-most-once` L487-488）；receipt 验签 + 绑定 L499-519；输出行数/字段检查 L520-528。
- **demo 参数** `[S]` `build_demo_policy` L533-555：`max_rows_per_action=3, aggregate_row_budget=5, max_plan_actions=8`；`build_demo_plan` L558-581 三步 2+2+1=5。

---

## 2. `zk-v2-host/`：Host 参考实现 ≠ Halo2 电路约束

### 2.1 `src/lib.rs`（617 行）— 全部为 Host 侧计算

- **文件自述** `[S]` L1-6：`Host-side reference implementation`；`full plan-root and statement binding remain subsequent implementation steps`。
- Poseidon P128Pow5T3 / ConstantLength，Pallas Base `[S]` L8-19, L64-66。
- `encode_action` `[S]` L161-232：14 个 field element 固定编码，含 resource/field/filter ID 表（L97-138）、兼容性检查（L140-154）。
- `PoseidonPlanTree` `[S]` L249-307：固定 16 叶、深度 4；`action_leaf` L234-236；`padding_leaf` L238-243；`parent_hash` L245-247。
- `quota_commitment` `[S]` L335-348 = Poseidon(D_QUOTA, budget, per_action_limit, blinding)。
- `statement_commitment` `[S]` L384-400 = Poseidon(D_STATEMENT, Cq, Rplan, n, ctx_hi/lo, schema_hi/lo)；`public_input_fields` L404-418 输出 8 项。
- **关键边界注释** `[S]` L350-351：`Host-side pre-check. The Halo2 circuit must independently enforce the same bounds; this function is not a substitute for constraints.`
- **fixture 占位** `[S]` `demo_statement` L449-459：`context_digest=[0x11;32]`, `schema_digest=[0x22;32]`，注释 L450-451 明说 deploment 前必须替换为真实 digest。

### 2.2 `src/quota_circuit.rs`（593 行）— 唯一真实 Halo2 电路，但仅配额子关系

- **文件头 non-goals** `[S]` L1-6：`proves only the quota sub-relation for a fixed three-action demo plan`；**不证明** 16-leaf Merkle root、statement commitment、schema 兼容、grant freshness、execution receipts。
- 电路结构 `[S]` `QuotaCircuit` L20-66：固定 `max_rows: [Option<u64>; 3]`（三个动作）；`without_witnesses` L189-191 返回 blank。
- 约束 `[S]` `configure` L193-341：
  - 16/20/32-bit range check（bit decomposition，L228-279）；
  - nonzero inverse witness（L281-286）；
  - per-action limit `L = m_i + d_i`（L288-294）；
  - aggregate sum `S = m0+m1+m2`（L296-303，**硬编码三项**）；
  - aggregate budget `B = S + dB`（L305-311）；
  - Poseidon 配额承诺 `Poseidon(D_QUOTA, B, L, blinding)`（L450-482）。
- **公开实例** `[S]` L484：`constrain_instance(commitment.cell(), config.instance, 0)`——**只有 instance[0]，即配额承诺**；无 plan_root、无 statement commitment、无 8 项公共输入。
- 测试 `[T]` `mod tests` L489-593：`MockProver::run(DEMO_K=9, ...)` L495, L506-510；10 个用例（合法/错误承诺/单步超限/总额超限/零值/u16 边界等）。**全部是 MockProver，无真实 create_proof/verify_proof**。

---

## 3. 集成状态：两条平行轨道，尚未合并

- `[D]` `README_STEP3_2.md` L18-29 explicit non-goals：不证明 16-leaf root、C_statement、可变 n、padding、schema 兼容、receipts、Ed25519 envelope；L29 `The Host Poseidon tree and statement functions remain reference implementations only. Do not claim that the full v0.2 relation is already proved.`
- `[D]` `docs/agent-exec-binding-mvp-step3-relation-spec-v0.2.md` L6-12, L306-310：目标规格，明说当前原型仅固定三动作配额子关系；实施顺序表 L352-367 中「证明与 Python 授权信封绑定」「证明接入执行网关」均为**待实现**。
- `[D]` `docs/data_access_threat_model.md` L86-106：`The Rust v2 prototype is not yet integrated into the Python execution gateway. ... the existing Python SHA-256 baseline remains the execution path, while the Halo2 implementation is a separate cryptographic prototype.` L82：网关**不独立验证隐藏策略谓词**，信任授权方。
- `[S]` 交叉验证：Python 执行路径全程用 SHA-256 + Ed25519；Rust host/circuit 用 Poseidon；二者无代码调用关系（无 FFI/序列化桥接证据）。规格 L23 明确要求「电路 R_plan 必须等于执行网关 Inclusion Proof 的 Poseidon 根」，但当前电路不产 R_plan，执行网关用 SHA-256 树——**双根脱节的担忧在当前版本尚未成为现实，因为 ZK 路径根本没接入执行**。

---

## 4. 测试覆盖清单 `[T]`（只读，未执行）

- `tests/test_agent_exec_binding.py` `def test_` 共约 29 项：含会话/租户替换 10 runs（L476）、重放与并发重放（L565-680）、过期/schema drift/伪造签名（L780-825）、可变 mapping 快照（L869）、适配器快照不可移绑定（L898）、工具异常 OUTCOME_UNKNOWN（L931）、无效 receipt（L953）、审计哈希篡改（L1107）、**E2.1 可检测适配器偏离 10 runs（L1262，注释明言 ASR stays 1.0）**、**E2.2 自洽恶意回执 10 runs（L1490，A/B/C/D 分类，测试不预设网关判定 L1496-1497）**。
- `tests/test_data_access.py` 约 20 项：三步计划、私有策略不披露、承诺开启匹配、总额/单步配额、字段/过滤越权、重排/跳步/重放、schema drift、越界行数（L68-179）。
- `tests/test_plan_batch.py` 约 13 项：顺序、总额、单步、篡改、重排、错误路径、跳步、重放、跨会话、schema drift（L74-172）。
- `zk-v2-host/src/lib.rs` 10 项 + `quota_circuit.rs` 10 项 = 20 项 Rust 单元测试（MockProver）。

---

## 5. 源码层结论（映射到 16 维对比的「本项目」列）

| 维度 | 本项目（B.1 基线） | 证据 |
|---|---|---|
| 1 Agent principal binding | PARTIAL：Python 签名 grant 绑 agent_id/principal；ZK 电路不涉身份 | `[S]` L238/L305/L421 |
| 2 Exact request binding | PARTIAL：单次调用绑 request_hash；多步绑 action_digest + Merkle path；仅 host 侧规范编码 | `[S]` L242/L409/L159 |
| 3 Context binding | PARTIAL：session/tenant/task 进签名 claim；电路侧仅 fixture digest | `[S]` L243/L321；`[S]` lib.rs L449 |
| 4 Policy/version binding | PARTIAL：policy_id/version/hash 进 grant；策略细节隐藏但网关不验证谓词 | `[S]` L240-241/L450；`[D]` threat_model L82 |
| 5 Tool schema binding | PARTIAL：schema_hash 取自可信适配器（design 正确），但非电路约束 | `[S]` L456-459/L427-430 |
| 6 Freshness/nonce/replay | PARTIAL：Ed25519 nonce + TTL；内存一次性 set，非持久 | `[S]` L246/L471-482; plan_batch L446-453 |
| 7 Multi-step plan binding | PARTIAL：签名基线有 SHA-256 Merkle + 顺序 + nullifier；Poseidon 16 叶树仅 host | `[S]` plan_batch L50-147; lib.rs L249-307 |
| 8 Delegation attenuation | NO：代码中无委托/衰减结构 | `[S]` 全仓无 delegation 原语 |
| 9 Hidden authorization attributes | PARTIAL：grant 只暴露 policy_commitment；对 agent/外部隐藏，对可信授权方透明 | `[S]` data_access L239-242/L313-327 |
| 10 Hidden aggregate quota | PARTIAL：SHA-256 基线隐藏 B；Halo2 承诺 (B,L,r) 但**未接入执行** | `[S]` L307-308; quota_circuit L474-484 |
| 11 Runtime execution evidence | PARTIAL：工具签 receipt；E2.1/E2.2 证明恶意适配器可绕过 | `[S]` L332-346; `[T]` L1262-1802 |
| 12 Tool receipt authenticity | YES(有限)：Ed25519 验签有效，绑定 8 项；仅证明持有密钥者作了声明 | `[S]` L523-537/L567-573 |
| 13 Protection vs malicious tool adapter | NO：源码自述只能事后检测，不能阻止副作用；E2.2 合法密钥可签虚假回执 | `[S]` L484-488; `[T]` L1490-1802 |
| 14 Durable cross-process replay state | NO：内存 set + lock，非持久、非跨副本 | `[S]` plan_batch L396/L444-445; threat_model L69 |
| 15 Formal security definitions | NO：无形式化安全定义/证明；研究 brief 自称 hypothesis | `[D]` research_brief L3 |
| 16 Experimental evaluation | PARTIAL：丰富单元测试 + E2.1/E2.2 对抗分类；无端到端性能/真实 proof 评测 | `[T]` 测试清单；`[S]` 电路仅 MockProver |

**一句话结论**：截至基线 `f304857`，这是一个**覆盖面广但层次分离的签名原型 + 一个孤立的配额 ZK 子电路**。签名基线实现了精确请求/上下文/schema/nonce/计划绑定与事后检测；ZK 电路只证明固定三动作配额承诺关系，既未接入执行网关，也未覆盖 CVA 所关心的「授权—执行绑定」缺口。
