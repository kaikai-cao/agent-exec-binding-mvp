# B.2.1 — MtDB 独立深审

**对象**：MtDB: A Decentralized Multi-Tenant Database for Secure Data Sharing（IEEE Blockchain 2025, pp.79–86）  
**全文来源**：NSF PAR `https://par.nsf.gov/servlets/purl/10673166`；官方元数据 `https://eprint.iacr.org/2025/2034`  
**等级**：`FULL_TEXT_VERIFIED`  
**页码约定**：下文“PDF 页”指全文 PDF 的物理页；MtDB 印刷页码为 79–86，二者相差 78。  
**证据限制**：IACR ePrint PDF 端点在本阶段被 Cloudflare 安全验证拦截；未把该挑战页冒充论文正文。全文结论来自 NSF PAR 开放版本，标题/作者/IEEE Blockchain 2025 状态与 ePrint 元数据、NSF 书目页一致。

---

## 0. 深审结论摘要

MtDB 与我们的场景有实质相似性：它把**数据所有者同意/策略**转换为**查询改写**，并在 SGX enclave 内执行改写后的查询。即使论文没有使用 Agent 一词，其“主体—查询—策略—TEE 执行”结构与“授权—执行绑定”高度同构。

但 MtDB 的绑定是**TEE 内部的结构性绑定**：enclave 先验授权、再改写查询、再执行；外部验证者只能验证 enclave measurement、链上元数据与 IPFS CID 完整性，**不能独立验证结果确实来自被授权查询的合规执行**。因此 MtDB 在其信任模型内覆盖了很大一部分 C（授权—执行绑定），但不是对外可验证的 A+B+C 联合证明。

---

## 1. 用户同意、可验证凭证、预定义策略如何表达？

| 形式 | 原文位置 | MtDB 中的表达 | 边界 |
|---|---|---|---|
| 一次性用户同意 | PDF 页 3，§IV-B；PDF 页 4，§IV-C2 | 用户签名的一次性 consent；owner-issued certificate 随查询提交 | 证书格式/有效期/撤销细节 UNKNOWN |
| 可验证凭证 | PDF 页 3，§IV-B | “verifiable credentials” 被列为可行验证方式；身份信息可来自 PKI 证书或匿名凭证并存放在链上 | 具体凭证方案 UNKNOWN；MtDB 明确不做内部身份管理 |
| 预定义访问控制策略 | PDF 页 3，§IV-B；PDF 页 4，§IV-B；PDF 页 6，Fig.3 | owner-defined policy entry 通过区块链共享；Fig.3 显示 subject/object/policy 映射，如 `Researcher / patient_table (owned by A) / Policy 1` | 策略语言不是独立形式化语言，而是可写成 SQL 语句/子查询 |
| 策略实体 | PDF 页 6，§V-C | “Data owners can define the access policy of their data by writing a SQL statement that controls what can be queried.” | 策略与查询同处 SQL 层，易与查询改写融合 |

**关键原文短引**：

- PDF 页 3，§IV-B：enclave “will first check if there is explicit consent … This could be verified through a one-time consent from the user's signature, verifiable credentials, or pre-defined access control policy entry shared through the blockchain.”
- PDF 页 4，§IV-C2：“authorization interaction and access control policy determination should happen outside MtDB.”
- PDF 页 6，§V-C：policy 是 “a SQL statement that controls what can be queried”。

---

## 2. 授权对象究竟是什么？

**结论：授权对象主要是“可访问的数据视图/行级过滤谓词”，不是具体查询文本，也不是查询模板或存储过程。**

证据：

1. PDF 页 3，§IV-A：每条记录归用户所有；“Every record r is owned by the user u … irrespective of the managing entity m that hosts it.” 系统要求 record-level / row-level 粒度。
2. PDF 页 6，§V-C：策略是 SQL 子查询，替换原查询中的 `table_name`，形成 `accessible_part` 视图；示例限制 `patient_id`、`Issue_time` 与投影列。
3. PDF 页 6，Fig.3：同一 querier 对不同 owner 的表由不同 policy 生成不同 subquery，并以 `UNION ALL` 合并。
4. PDF 页 7，§V-C：默认 ownership-based filtering 还用于减少需从 IPFS 获取的 CID 数量。

因此：

- **数据访问**：YES，行级/记录级数据域。
- **查询类别**：PARTIAL，只通过策略间接限定可查询的数据范围。
- **查询模板**：UNKNOWN，论文未定义模板语言。
- **具体查询**：NO，策略不是“只允许这条 SQL”；原查询仍需满足改写后的数据域。
- **存储过程**：NO；这是 EnclaveDB 的模型，不是 MtDB 的授权对象。

---

## 3. 策略检查发生在执行前、执行中还是执行后？

**执行前，且在 enclave 内。**

证据：

- PDF 页 4，§IV-C3：收到查询后，“The enclave first verifies authorization … It then dynamically rewrites the query … The engine retrieves the encrypted partitions via IPFS, decrypts them within the enclave, and executes the rewritten query …”
- PDF 页 6，§V-C：策略过滤器“applied to the original query request and enforced with the integrity guarantee from the SGX enclave”。

执行顺序是：

```text
Query Interface
  → In-Enclave Engine 验证 consent / policy
  → Query Rewriter 生成 policy-enforced query
  → 取索引与密文分区
  → enclave 内解密并执行 rewritten query
  → 返回结果
```

不是执行后过滤；PDF 页 6，§V-C 还指出被过滤的行对应用不可见，若全部过滤则返回空集。

---

## 4. 策略改写后的查询与实际执行的查询如何绑定？

**绑定方式是 enclave 内代码路径与内存隔离，不是对外密码学证明。**

证据链：

1. PDF 页 4，§IV-C3：enclave 动态改写查询，然后“executes the rewritten query over the decrypted data”。
2. PDF 页 6，§V-C：改写通过替换 `table_name` 为策略子查询完成；rewritten query “will then be processed by the query engine and executed over the table as a normal query process”。
3. PDF 页 7，§V-C：查询优化器可在 enclave 内重排算子以寻找 cheapest plan。

可得结论：

- **语义绑定**：实际执行对象是 rewritten query，不是原始查询。
- **执行完整性绑定**：依赖 SGX enclave 保护 query engine、访问控制与解密过程不被外部篡改。
- **外部可验证绑定**：NO。论文没有生成 `π` 证明 `Q_rewritten` 与 `Q_executed` 的关系，也没有结果 VO 或 attestation-backed query digest。
- **计划层绑定**：UNKNOWN/宽松。优化器可改变执行计划，故“实际执行的物理查询计划”与 rewritten SQL 的逐字一致性未被定义。

---

## 5. SGX enclave、远程证明、区块链分别承担什么安全职责？

| 组件 | 职责 | 原文定位 |
|---|---|---|
| SGX enclave | 执行访问控制、查询改写、索引重建、解密、查询执行；提供内存隔离与完整性 | PDF 页 3 §III-C；PDF 页 4 §IV-B；PDF 页 5 §IV-D；PDF 页 6 §V-C |
| Remote Attestation | 让远端验证 enclave identity/integrity，建立安全通道 provisioning 密钥 | PDF 页 3 §III-C；PDF 页 5 §V-A/算法 1 说明 |
| Blockchain | 元数据公告板：table definitions、delta index CIDs、partition decryption keys、identity/policy 信息或引用；提供不可篡改/可审计记录 | PDF 页 4 §IV-B；PDF 页 5 §V-B；PDF 页 5 “auditable trail of index changes” |
| Smart contracts | 元数据存取规则与链上索引记录 | PDF 页 3 §III-B；PDF 页 4 §IV-B |
| IPFS | 加密数据分区与加密索引文件的持久存储和 CID 寻址 | PDF 页 3 §III-A；PDF 页 4 §IV-B；PDF 页 5 §V-B |

一句话：SGX 负责“执行与强制”，RA 负责“代码/平台身份与密钥投放”，区块链负责“元数据协调与可审计性”，IPFS 负责“内容寻址存储”。

---

## 6. 外部验证者可以独立验证哪些事实？

可独立验证：

1. **enclave 身份/代码度量**：通过 hardware-signed quote / measurement（PDF 页 3 §III-C）。
2. **链上元数据完整性与历史**：区块链哈希链、Merkle tree、timestamp 与 smart contract 执行（PDF 页 3 §III-B）。
3. **IPFS 内容完整性**：CID 对应内容（PDF 页 3 §III-A）。
4. **索引变化 Trail**：delta CIDs 的链上记录（PDF 页 5 §V-B）。

不能独立验证：

1. 某次结果 `R` 是否来自某个被授权查询；
2. 原始查询与改写后查询的语义关系；
3. owner policy 是否被按声明执行；
4. 查询结果与指定数据库快照的逐行正确性和完整性；
5. 跨会话 nonce/重放/freshness 状态。

这些性质在 MtDB 中由 enclave 内部执行与 SGX 信任根保证，而非由外部验证者通过密码学证据重建。

---

## 7. 系统依赖哪些信任根？

| 信任根 | 具体内容 | 原文定位 |
|---|---|---|
| 硬件 | Intel SGX 隔离、EPC 加密/完整性、MEE、quote 签名 | PDF 页 3 §III-C |
| enclave 代码 | Query Interface/In-Enclave Engine/Query Rewriter/DuckDB/Gramine 的度量与正确性 | PDF 页 6–7 §V-C；PDF 页 7 §VI-A |
| 密钥投放 | 通过 RA 安全通道把 symmetric key / `k_enclave` 提供给授权 enclave；DKG 给 registered TEE nodes | PDF 页 4 §IV-B；PDF 页 5 §V-A |
| 区块链 | 共识、链上元数据写入方身份、不可篡改假设 | PDF 页 3 §III-B；PDF 页 4 §IV-B |
| IPFS | 多数节点诚实、按 CID 最终可取回；侧信道/微架构攻击明确 out of scope | PDF 页 5 §IV-D |
| 身份/PKI | MtDB 不做内部身份管理，依赖外部 PKI/匿名凭证/owner policy | PDF 页 3 §IV-B；PDF 页 4 §IV-C2 |
| 运营方 | 医院作为 service manager 上传分区并更新索引 delta | PDF 页 3 §IV-A；PDF 页 5 §V-B |

---

## 8. 动态授权撤销、策略版本变更、跨会话防重放、快照 freshness？

| 性质 | 判断 | 依据与边界 |
|---|---|---|
| 动态授权撤销 | `UNKNOWN / NOT_SPECIFIED` | Fig.3 显示 “pre-authorized on-chain entry updated by A”，说明策略可更新；但全文未给出撤销协议、撤销传播延迟或撤销后旧 consent 失效机制。 |
| 策略版本变更 | `UNKNOWN / NOT_SPECIFIED` | 策略以 SQL 子查询/链上条目表达；未发现 version 字段、版本协商或旧版本拒绝规则。 |
| 跨会话防重放 | `UNKNOWN / NOT_SPECIFIED` | 一次性 consent 与 certificate 被提及，但未发现 nonce/expiry/nullifier 机制；“one-time”是否由状态强制 UNKNOWN。 |
| 数据库快照 freshness | `PARTIAL / NOT_PROVEN` | delta index 异步追加，链上记录形成审计 trail；节点可重建最新索引。但论文明确“trading strict real-time consistency for substantial efficiency gains”（PDF 页 6 §V-B），未给快照承诺、版本单调性或 rollback 拒绝证明。 |

**不得误判**：不能把“链上可审计索引变化”直接写成“外部可验证 freshness”；前者只说明变更历史难篡改，后者还要求验证者确认当前查询绑定的是最新且未被回滚的状态。

---

## 9. 是否保护 SQL、参数、主体身份和策略属性？

| 对象 | 保护范围 | 判断 |
|---|---|---|
| SQL / 参数 | 在 enclave 内处理，内存隔离抵御宿主/特权软件窥探；查询接口经 HTTPS | `PARTIAL`：对不可信 host/网络外部有保护；论文未给外部验证者的 query privacy 定义，也未讨论访问模式/侧信道（明确 out of scope）。 |
| 主体身份 | 可来自 PKI/匿名凭证或链上身份元数据；链上元数据由 enclave 加密后记录 | `PARTIAL`：身份机制外包，保护依赖外部凭证系统与 enclave 加密；不是 ZK 隐藏主体属性。 |
| 策略属性 | 策略或引用通过区块链共享；enclave 内取回并执行 | `PARTIAL`：对未授权 enclave 隐藏链上元数据，但论文未定义向验证者隐藏策略属性。 |
| 数据/结果 | 分区密文存 IPFS，enclave 内解密；结果经 HTTPS 返回 | `PARTIAL`：依赖 TEE，不提供 ZK/外验证隐藏语义。 |

MtDB 的隐私是**TEE 边界隐私**，不是“外部验证者看不到查询/策略但能验证关系”的 ZK 隐私。

---

## 10. 去掉 SGX / 保留 SGX 时分别如何？

### 10.1 若去掉 SGX

立即失效的性质：

1. 访问控制在 enclave 内被完整性保护地执行；
2. 查询改写与查询引擎执行不被 host/管理员篡改；
3. 分区解密与元数据解密密钥保护；
4. 远程证明带来的代码度量与密钥投放通道；
5. “策略直接作用于 SQL 语句并执行”的端到端完整性。

仍可保留：

- IPFS 的 CID 内容寻址完整性；
- 区块链元数据不可篡改性与审计 trail；
- 数据静态加密（若不依赖 enclave 管理密钥）。

也就是说，去掉 SGX 后 MtDB 退化为“链上元数据 + IPFS 存储 + 普通 SQL 查询”，其 fine-grained policy enforcement integrity 不再成立。

### 10.2 若保留 SGX，拟议 ZK 方案还增加什么？

**有条件的增量**：

1. 若外部验证者不接受 SGX measurement/硬件为信任根，ZK 可证明 `Grant` 满足策略、`Q_exec` 与 `Q_auth` 同 witness、且 `R=Eval(Q,D_S)`，无需信任 enclave 代码语义。
2. 若查询/参数/策略属性需对验证者隐藏，ZK 可提供隐藏 witness 的关系证明；MtDB 本身不做这一点。
3. 若快照版本进入绑定，ZK 关系可把 `C_D`/版本/nonce 纳入公开输入，拒绝旧快照重放。

**没有自动增量**：

1. 如果验证者已经信任 SGX measurement 和 enclave 代码，则 ZKP 与 enclave 内强制在功能上高度重叠；
2. ZKP 不能证明 enclave 外部真实副作用；
3. ZKP 不能凭空建立策略发行者合法性，仍需策略根信任；
4. 若只是把授权证明与查询证明按公开 policy hash 拼接，且查询公开，则 ZKP 无实质增量。

---

## 11. 深审判断

MtDB 是强近邻，但不是我们问题的终结者：

- 它证明“策略改写 + TEE 执行”可以在多租户 DB 中落地；
- 它没有给外部验证者一个独立的、隐藏查询的策略满足性与查询执行联合关系；
- 它没有完整定义动态撤销、版本、跨会话防重放与快照 freshness；
- 因此它削弱了“新增 TEE 绑定系统”的创新性，但没有直接填满“无 TEE 单一信任根、隐藏查询/策略、外部可验证联合绑定”这一窄格。

不过，本阶段最终是否 GO 不能只看 MtDB；必须与 EnclaveDB、CorrectDB 和 ZK/E1 基线合并判断，见 `baseline-comparison.md` 与 `research-decision.md`。
