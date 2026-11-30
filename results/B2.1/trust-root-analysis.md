# B.2.1 — 信任根分析

**目的**：把“谁能证明什么”与“谁必须被信任”分开。  
**原则**：ZKP 只能消除部分信任根，不能消除策略合法性、快照 freshness 与外部执行因果链的所有信任根。

---

## 1. 六类信任根

| 信任根 | 具体对象 | 失效后会怎样 | 可由 ZKP 消除吗 |
|---|---|---|---|
| 策略发行者 | `pk_issuer`、`policy_id/version`、`Com_P` 签名、组织 PKI | 验证者无法知道某策略是否被组织认可；ZKP 只能证明“存在满足策略的 witness” | NO，只能转移为透明日志/多方签名 |
| 快照权威 | `pk_snap`、`C_D`、`v_S`、append-only log | 证明只能说明某个快照上的查询正确，无法说明是最新状态 | NO，需单调状态/日志 |
| 授权凭证发行者 | `Grant` 签名、principal 属性来源、delegation 链 | 无法建立“该 Agent 有权” | NO，ZKP 可隐藏属性但不能凭空建立合法性 |
| 证明系统 | `vk_auth`、`vk_query`、setup/CRS、soundness | 证明不再可信，拼接/伪造可能 | 本身是 ZKP 的信任根；可透明 setup 降低 |
| 执行观察点 | TEE measurement、SCPU 签名、DB 内 query digest、可信 trace | 层级 C“真实执行”无法成立；只能证明关系 | PARTIAL：ZK 证明关系，不证明外部因果 |
| 会话状态 | nonce、session、expiry、nullifier、最新 `v_S` | 可重放旧授权/旧结果/旧快照 | PARTIAL：ZK 证明 nonce 进入关系，但状态记录需外部可信维护 |

---

## 2. MtDB 的信任根展开

| 类别 | MtDB 依据 | 结论 |
|---|---|---|
| 硬件 | SGX isolation、EPC/MEE、quote 签名（PDF 页 3 §III-C） | 核心信任根；所有访问控制和执行完整性依赖它 |
| 代码 | Query Interface、In-Enclave Engine、Query Rewriter、DuckDB/Gramine measurement | 验证者信任 measurement 对应正确代码 |
| 密钥 | RA 安全通道 provisioning 对称密钥；registered TEE nodes 通过 DKG 共享密钥（PDF 页 5 §V-A） | 密钥投放与节点注册是信任根 |
| 元数据写入 | 医院/agency 更新索引 delta；链上写表定义、CID、密钥、策略引用（PDF 页 4 §IV-B） | 写入方身份与策略真实性是信任根 |
| 区块链 | 共识、不可篡改、可用性（PDF 页 3 §III-B） | 元数据历史可信，但不证明查询结果 |
| IPFS | 多数节点诚实、按 CID 最终可取回（PDF 页 5 §IV-D） | 存储可用性信任根 |
| 身份 | 外部 PKI/匿名凭证；MtDB 不内部管理身份（PDF 页 4 §IV-C2） | 主体合法性外包 |

**ZKP 若替换 SGX 信任根，只能替换“执行关系正确性”的部分；策略发行、快照写入、身份 PKI 和最新状态仍需保留。**

---

## 3. EnclaveDB 的信任根展开

| 类别 | EnclaveDB 依据 | 结论 |
|---|---|---|
| 硬件 | Intel SGX；处理器可信；物理封装不可拆（PDF 页 3 §III） | 强信任根 |
| 代码 | enclave 内代码正确且不故意泄露；查询/表定义预编译并进入 measurement（PDF 页 4 §IV-B） | 代码正确性被假设；增删查询需重新部署 |
| 客户端 | SQL clients 与 KMS 被信任（PDF 页 3 §III） | 客户端/查询编译端是信任根 |
| 认证 | quote measurement；客户端证书/token；实现中证书嵌入 engine binary（PDF 页 5 §IV-C） | 客户端授权集合静态 |
| 请求绑定 | 参数用 SK 做 AEAD，AAD 含 parameter position/type 与 nonce 防重放；binary 元数据校验 procedure name/positions/types（PDF 页 5 §IV-C） | 在 TEE 内达到层级 B/C，但不是对外 ZK 证明 |
| 日志 | 协议检查 log/checkpoint 的完整性与 freshness，抵御回滚/分叉/乱序（PDF 页 3、§V） | freshness 由 enclave 协议维护 |

**若去掉 SGX 或怀疑 measurement 对应的代码语义，EnclaveDB 的请求绑定无法独立成立。**

---

## 4. CorrectDB 的信任根展开

| 类别 | CorrectDB 依据 | 结论 |
|---|---|---|
| 硬件 | IBM 4764 SCPU 防篡改；异常物理操作销毁状态（PDF 页 2 §2.3） | 硬件信任根 |
| 数据所有者 | 上传数据与 ADS；公钥分发 | 承诺根来自 owner |
| 服务方 | 不可信；可篡改结果但应被 VO/SCPU 检测（PDF 页 2 §2） | 被排除出核心信任根 |
| SCPU 查询处理 | ADS root 存于 SCPU，leaf/MHT 校验，查询在 SCPU 处理（PDF 页 5 §5） | 查询正确性与完整性依赖 SCPU |
| 请求绑定 | `D(R)=H(Cid||Qc||Nonce||H(t1)||...)`，SCPU 签名，nonce 防旧结果重放（PDF 页 7 §5.6） | 强绑定 `Cid/Qc/Nonce/R`，但绑定的是提交给 SCPU 的 `Qc` |
| 访问控制 | 可在 SCPU 内执行；runtime compliance policy 也可由 SCPU 执行（PDF 页 4 §4） | 执行端授权依赖 SCPU，不需要外部 ZK |

**CorrectDB 最接近我们想要的“同一查询实例绑定”，但它绑定的是客户端提交的 `Qc`，不是 Agent 授权上下文中的 `Qauth`；且信任根是 SCPU。**

---

## 5. 候选联合 ZK 方案的信任根展开

| 类别 | 仍需信任 | 是否可移除 |
|---|---|---|
| 策略发行者 | 是，`pk_issuer` / 组织 PKI / transparency log | 否 |
| 快照权威 | 是，`pk_snap` + 单调版本/日志 | 否 |
| 证明系统 | 是，验证密钥与 soundness | 否，只能选择透明/可审计 setup |
| 执行观察点 | 层级 B 可不需要 TEE；层级 C 仍需要 | 否，关系证明不证明外部因果 |
| 会话状态 | 是，nonce/nullifier/最新版本的防重放状态 | 否 |
| 工具链/编码 | 是，SQL 规范化与 witness 编码一致 | 可工程降低，不可消除 |

---

## 6. 外部执行问题不可消除的论证

考虑验证者接受：

```text
VerifyJoint(Com_Q, C_D, Com_R, π_auth, π_query) = 1
```

 malicious prover 仍可：

1. 选择一个合法的 `Q`、`Grant` 与 `D_S`，生成有效证明；
2. 但把另一个请求发送给生产 DB；
3. 返回与证明一致但与实际外部副作用无关的结果。

验证者能确认“某个合法关系存在”，不能确认“该关系就是现实世界中发生的那次执行”。要确认后者必须增加：

- TEE 内请求验证（EnclaveDB）；
- SCPU 签名的 query digest（CorrectDB）；
- enclave 内策略改写后执行（MtDB）；
- 可验证执行轨迹或 DB 内部审计机制。

这些都重新引入执行端信任根。

---

## 7. 信任根结论

1. ZKP 的主要增量是把“执行关系语义”从 TEE 代码可信迁移到证明系统 soundness，并隐藏 query/policy witness。
2. 它不能消除策略合法性、快照 freshness、会话防重放和层级 C 外部执行信任根。
3. 因为 EnclaveDB/CorrectDB 已在 TEE/SCPU 模型下给出强请求—结果绑定，单纯替换硬件信任根不构成新的密码学性质。
4. 只有在“验证者拒绝任何硬件/执行端信任根，但仍要外部可验证的隐藏关系”时，ZKP 才有必要性；这个场景需要进一步限制，且本阶段未找到必须新构造的缺口。
