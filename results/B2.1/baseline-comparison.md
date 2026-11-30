# B.2.1 — 四种基线的公平比较

**比较原则**：同一对手能力，显式列出不同信任根；不把“功能列表”当成安全性质。  
**阶段限制**：本阶段不运行新实验；成本为结构性比较，不声明具体性能优势。

---

## 1. 共同威胁模型

| 实体 | 能力 |
|---|---|
| 恶意工具适配器 / Agent 网关 | 可替换查询、参数、上下文；可重放旧凭证；可拼接不同证明 |
| 恶意 DB 代理 / 服务方 | 可返回错误结果、 omit 元组、使用旧快照、重放旧结果 |
| 外部验证者 | 只看公开证据，不直接观察 DB 内部执行 |
| 数据所有者 / 策略发行者 | 在基线中可配置为可信或不可信，按行注明 |
| 硬件 TEE | 在 TEE 基线中可信；在其他基线中不作为默认信任根 |
| DoS / 侧信道 | 不在本阶段目标内 |

四种方案面对的是同一组对手，但把不同组件放进信任根。

---

## 2. 四基线定义

1. **B-SIG**：签名 + 查询摘要 + nonce + 策略版本  
   `Sig(issuer, H(Q_auth) || policy_id || version || nonce || C_D || v_S || expiry)`，验证结果摘要另由 DB/网关签名。

2. **B-TEE**：TEE / Remote Attestation + 执行端策略检查  
   代表：EnclaveDB（预编译存储过程 + 请求验证 + nonce AEAD）、MtDB（enclave 内策略改写后执行）、CorrectDB（SCPU 内查询处理 + 签名结果 digest）。

3. **B-ZK-SEP**：现有 ZK 数据库查询证明 + 外部授权检查  
   代表：ZKSQL/PoneglyphDB 证明 `R=Eval(Q,D_S)`；CVA/NiyamAI 证明策略满足；验证者分别检查两类证据。

4. **B-JOINT**：候选联合证明  
   `π_auth` 与 `π_query` 共享 `Com_Q` 与 `ctx_hash`，策略根、快照根进入同一验证上下文。

---

## 3. 主比较表

| 维度 | B-SIG | B-TEE | B-ZK-SEP | B-JOINT |
|---|---|---|---|---|
| 授权正确性 | `PARTIAL`：验证发行者签名与策略版本，但隐藏属性需额外 ZK | `YES`：EnclaveDB 客户端证书/公钥白名单；MtDB owner consent/policy；CorrectDB SCPU 可执行 ACL | `YES`：CVA/NiyamAI 可证 principal/policy 关系；但依赖发行者根 | `YES`：策略根 + `π_auth`，与查询实例共享承诺 |
| 查询正确性 | `NO`：签名不证明 `R=Eval(Q,D)` | `YES`（TEE 内）/ `YES`（CorrectDB ADS+VO）；信任 SCPU/enclave | `YES`：ZKSQL/PoneglyphDB 证明承诺快照上的执行 | `YES`：复用 `π_query` |
| 授权—执行绑定 | `CONDITIONAL`：若查询公开且摘要覆盖所有字段，可绑层级 B；不绑真实执行 | `YES within TEE`：EnclaveDB 校验 procedure/params/nonce；CorrectDB `H(Cid||Qc||Nonce||H(R))`；MtDB 改写后执行 | `NO/LOW`：分别验证 A 与 B 仍可拼接；除非额外共享查询承诺 | `YES for relation`：共享 `Com_Q`/`ctx_hash`；层级 C 仍需观察点 |
| 隐私 | `NO`：查询摘要可字典枚举；身份/策略通常可见 | `PARTIAL`：TEE 边界内隐藏，验证者只信 measurement；访问模式/侧信道不在范围 | `PARTIAL`：ZKSQL 隐藏数据记录；查询/DAG 公开；CVA 可隐藏部分授权属性 | `YES（条件）`：隐藏 Q/参数/策略属性；取决于承诺与 ZK circuit |
| 恶意代理 | `PARTIAL`：防未签名替换，不能防持有合法签名的替换/拼接 | `YES in TEE`：恶意 host 可乱序调用但请求验证/AEAD nonce 阻断；恶意 enclave 代码不在威胁模型 | `LOW`：恶意代理可组合 Q_auth 的授权证明与 Q_other 的查询证明 | `YES for splicing`：共享 witness 阻断拼接；不能证明外部执行 |
| 快照 freshness | `PARTIAL`：需可信 `v_S`/log，否则旧签名仍有效 | `YES in TEE`：EnclaveDB log freshness；MtDB delta index trail（非严格实时）；CorrectDB SCPU 更新 ADS | `NO by default`：证明某个已承诺快照，更新/回滚外部处理 | `CONDITIONAL`：可把 `C_D/v_S/π_fresh` 放入公开输入；仍依赖快照权威 |
| 外部可验证性 | `YES`：签名/摘要可直接验证 | `NO/LOW`：外部只验证 quote/measurement 与签名，不验证语义关系 | `YES for E1`：验证证明；不验证绑定 | `YES for joint relation`：一次验证联合关系；不验证现实副作用 |
| 信任根 |  issuer PKI、nonce 状态、最新快照状态 | Intel SGX/SCPU、measurement、代码、KMS/公钥白名单、日志 |  issuer、DB owner 承诺、证明系统 | issuer、快照权威、证明系统、会话状态；层级 C 仍需执行观察 |
| 成本 | 最低：少量签名/哈希/状态 | 中高：enclave 部署、RA、TCB 审计、日志协议；运行时开销依系统 | 高：每个查询生成 ZK proof；授权证明另计 | 高：`π_auth + π_query` 电路/证明/验证与共享承诺；本阶段未测 |
| 适用条件 | 查询公开、验证者信任发行者与快照状态 | 可信任硬件/代码 measurement，且接受 TEE 为执行根 | 需 E1 且接受查询公开/部分公开，绑定另解 | 需隐藏 Q/策略、拒绝 TEE 单一根、且要求同一实例联合验证 |

---

## 4. 相同威胁模型下的关键结论

### 4.1 B-SIG 对公开查询已经够强

若验证者知道完整 `Q`，且策略发行者与快照权威可信，`H(Q)||nonce||v_S` 的签名可阻断：

- 未授权查询替换；
- 旧授权重放；
- 旧结果错配。

但对隐藏查询无效：公开摘要可被字典枚举；若只签 `Q_auth` 而执行证明用 `Q_other`，仍可拼接。

### 4.2 B-TEE 已经覆盖“同一查询实例”的大部分语义

- EnclaveDB：procedure name/parameter positions/types 与 binary metadata 绑定，参数 AEAD 带 nonce，防重放（PDF 页 5 §IV-C）。
- CorrectDB：`D(R)=H(Cid||Qc||Nonce||H(t_i))` 由 SCPU 签名，直接绑定 client/query/nonce/result（PDF 页 7 §5.6）。
- MtDB：enclave 内授权验证 → 查询改写 → 执行，绑定由代码路径和 SGX 内存隔离保证（PDF 页 4 §IV-C3、页 6 §V-C）。

这说明“请求与执行一致”不是留白；留白只在**不信任硬件/代码根**且**隐藏语义**时。

### 4.3 B-ZK-SEP 仍可拼接

ZKSQL/PoneglyphDB 证明 `R=Eval(Q,D_S)`；CVA/NiyamAI 证明策略满足。若两个证明没有共享 `Com_Q` 与 `ctx_hash`，恶意代理可使用：

```text
π_auth for Q_auth
π_query for Q_other
```

两者分别有效，联合命题却假。B.2 的 `A∧B⇏C` 成立。

### 4.4 B-JOINT 修复拼接，但不是新原语

共享 `Com_Q` 使 `π_auth` 与 `π_query` 必须对同一 `Q` 开放；这是实质语义增量。但实现上：

- 单一 ZK circuit 合取两个关系；或两个 proof 共享承诺；
- 都是标准 ZK 工程模式。

因此 B-JOINT 不是“现有组件无法简单组合”，而是“现有组件没有以共享 witness 方式组合”；一旦这样组合，缺口消失。

---

## 5. 成本与必要性判断

| 需求组合 | 最简足够方案 |
|---|---|
| 查询公开 + 信任 issuer + 信任快照 | B-SIG |
| 查询公开 + 恶意 DB 服务方 | B-SIG + 查询证明/ADS（E1） |
| 可信任 TEE + 需执行端授权 | B-TEE |
| 隐藏数据记录但查询公开 | 现有 ZK 查询证明 |
| 隐藏授权属性但不证明 DB 执行 | CVA/NiyamAI 类授权 ZK |
| 隐藏 Q/策略 + 不信任 TEE + 外部验证联合关系 | B-JOINT；标准 ZK 合取可满足 |
| 需要证明生产 DB 真实副作用 | 任何纯关系证明不足；必须增加 TEE/日志/DB 内观察点 |

---

## 6. 比较结论

1. 对大多数需求，签名、TEE 或已有 ZK 组件已足够。
2. B-JOINT 的实质增量是“共享 witness 的非拼接语义”，不是新的密码学构造。
3. 若继续推进协议设计，必须先证明：在拒绝 TEE 单一根的同时，仍存在一个无法由标准共享承诺 ZK 合取实现的性质。本阶段未找到该性质。
