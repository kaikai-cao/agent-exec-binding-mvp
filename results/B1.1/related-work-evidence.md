# B.1.1 — 执行时信任锚定向文献证据

**检索/核验日期**：2026-11-30
**范围**：只审查与 B.1.1 核心问题直接相关的五类机制，不做完整 surveys；证据等级按原文/官方页面核实程度标注。
**核心问题**：当工具适配器本身不可信时，授权证明、执行回执和真实执行之间还缺什么？

## 证据等级定义

- `PRIMARY_FULL_TEXT_VERIFIED`：取得原始论文/规范全文并核对具体章节。
- `OFFICIAL_DRAFT_VERIFIED`：取得官方 IETF Datatracker 草案页/正文并核对状态与边界声明。
- `RFC_FULL_TEXT_VERIFIED`：取得 RFC 正文并核对章节；若已被更新，明确标注。
- `OFFICIAL_VENDOR_PAGE_VERIFIED`：取得厂商官方产品/文档页面并核对能力声明。
- `NOT_EXPLICITLY_MODELED`：在所核原文中未找到明确术语或机制，不据此推断作者立场。

---

## 1. CVA — Cryptographically Verifiable Authorization for Autonomous AI Agents

**来源**：Frontiers in Computer Science 8:1966725，DOI 10.3389/fcomp.2026.1966725，全文页。
**等级**：`PRIMARY_FULL_TEXT_VERIFIED`

### 1.1 三层绑定分离

原文关键句：

- Abstract：`structural separation among identity binding, authorization-request binding, and runtime execution binding as a central open problem`
- §1 Eq.8：`Identity Evidence≢Authorization Evidence≢Execution Evidence.`
- §4.5 Eq.43：`Authorization Request Binding≢ Runtime Execution Binding.`
- §6 Eq.56：`Identity Binding≢Authorization Request Binding ≢Runtime Execution Binding.`

CVA 的定义是：执行证据是关于 `what action was actually executed at runtime` 的证据，授权证据只说明具体请求在某上下文中满足策略。两者结构上不同。

### 1.2 ZKP 授权证明的边界

原文关键句：

- §4.5：`VerifyAuth(pp,xq,π)=1⇏qexec=qauth`
- §4.5：`This does not imply that the runtime subsequently executes the same request.`
- §4.5：`it has no access to the runtime state at execution time and cannot constrain what the agent subsequently does with the authorization it receives.`

结论：CVA 的 ZKP 证明承诺请求满足策略，但**不推出实际执行请求等于授权请求**。这是 B.1.1 主问题的直接文献依据。

### 1.3 执行时信任锚

原文关键句：

- §4.5：`Closing this gap requires a trust anchor that operates at execution time rather than at proof generation time.`
- §4.5：`Establishing runtime consistency requires an additional trusted evidence mechanism, such as remote attestation, a trusted execution environment, or verifiable execution receipts, beyond the guarantees of the ZKP authorization relation.`
- §4.5：`This constitutes an open problem and is identified as part of the research agenda.`
- §4 Table 2：`Runtime execution binding — No trusted execution evidence — Open`
- §5.2：`leaving full context binding and runtime execution binding outside the implemented scope.`
- §7：`Runtime execution binding is an open problem not addressed by the ZKP authorization layer alone`

因此，TEE/远程证明/可验证执行回执在 CVA 中是**未来方向与开放问题**，不是已实现机制。

### 1.4 TOCTOU / 上下文漂移

- §6：`dynamic execution introduces a time-of-check-to-time-of-use problem.`
- §6 Eq.57：`ctv≠cte.`
- §6 Eq.58：`Authorized(q,ctv)=1⇏Authorized(q,cte)=1.`

### 1.5 未明确覆盖的内容

在所核全文中未找到 `malicious tool adapter` 这一术语或专门威胁模型。可以确认 CVA 将 runtime execution binding 列为开放问题；不能进一步声称 CVA 已形式化建模“持有合法工具密钥并签自洽谎言的适配器”。标为 `NOT_EXPLICITLY_MODELED`。

---

## 2. TEE / Remote Attestation — Intel SGX 与 AMD SEV

**来源**：
- Intel：`Attestation Services for Intel SGX` 官方页面。
- AMD：`Confidential Computing Starts with AMD EPYC Server CPUs` 官方页面。

**等级**：`OFFICIAL_VENDOR_PAGE_VERIFIED`

### Intel SGX

官方页面关于远程证明的关键句：

- `Remote attestation gives the relying party increased confidence that the software is running: Inside an Intel SGX enclave; On a fully updated system at the latest security level (TCB version)`
- `Attestation results provide: The identity of the software being attested; Details of an unmeasured state (such as the execution mode); An assessment of possible software tampering`
- `After an enclave successfully attests itself to a relying party, an encrypted communication channel can be established...`

官方页面还说明 SGX 当前支持基于 ECDSA 的远程证明，并可通过 DCAP 构建第三方/本地证明服务；EPID attestation service 已于 2025-04-02 停用。

### AMD SEV

官方页面关键句：

- `confidential computing ... securing applications and data while they are in use inside encrypted, trusted execution environments (TEEs)`
- `AMD SEV generates an attestation report at launch and when authorized by the confidential VM or a remote party. The report includes an endorsement key that traces authenticity back to the hardware root of trust.`
- `AMD SEV verifies confidentiality at runtime and provides auditable attestation logs that show workloads are protected.`

### 边界判断

两页官方材料支持的是：软件/VM 在 TEE 中运行、平台/TCB 状态、硬件信任根、隔离与报告真实性。它们**没有声称**远程证明本身证明每次应用级工具调用的语义正确性、数据库内容真实性或外部副作用。要覆盖 E2.2，仍须把授权请求、执行上下文、真实输入/输出绑定到证明，且要定义 enclave/VM 外部 I/O 与数据库的可信边界。否则只是把信任从工具服务器转移到硬件/证明链。

---

## 3. Verifiable Execution / Verifiable Execution Receipts

**来源**：CVA §4.5/§6/§8；B.1 已核全文。
**等级**：`PRIMARY_FULL_TEXT_VERIFIED`（仅作为研究议程与机制方向；未见本文实现）

CVA 明确列出 `remote attestation, a trusted execution environment, or verifiable execution receipts` 作为补足 runtime execution binding 的额外证据机制，但同时写明其 PoC 未实现 context binding 与 runtime execution binding。

边界判断：
- 若“可验证执行”是对一段计算关系的形式化证明，它可证明承诺输入/输出满足给定关系；但不能自动证明输入来自真实外部请求、数据库状态真实、副作用已发生。
- 若用 ZK 证明隐藏执行轨迹满足授权谓词，则 ZKP 是核心技术；但前提是执行轨迹本身由可信捕获机制产生。ZKP 不能凭空把不可信工具的自述变成真实执行证据。
- 当前 CVA 只给出开放方向，不能写成已解决或已集成。

---

## 4. Execution Receipt / Attestation Receipt — AER-1

**来源**：IETF Datatracker `draft-zambo-aer1-26`，2026-10-22。
**等级**：`OFFICIAL_DRAFT_VERIFIED`

### 状态

- `Active Internet-Draft (individual)`
- 标题：`AER-1: A Portable Execution Receipt for AI Agent Tool Calls`
- `Intended status: Informational`
- `Intended RFC status (None)`
- `Expires: 25 April 2027`

因此必须写成 **Internet-Draft**，不是正式 IETF 标准。

### 边界声明

关键句：

- `what did this system record for this execution?`
- `A receipt reports observation, not an unsupported claim about the world beyond the observation.`
- `does not prove an external business outcome the system did not observe`
- `does not turn a planned, blocked, or preview action into a completed execution.`
- `A passing hash confirms the bytes match the commitment; it does not confirm anything the system did not observe.`
- `integrity of the presented bytes only.`
- `tamper evidence for the sequence, not truth about the world.`
- `not that the recorded arguments were the ones actually executed.`

### 对 E2.2 的含义

AER-1 的纪律会把“合法密钥签署但未被系统观察的自洽声明”降级为 report/provenance，而不是 observation；但它仍不能防止控制记录系统的恶意适配器写入虚假 observation。回执只证明记录字节/序列完整性，不证明外部执行真实性。

---

## 5. Transparency Log / Append-only Audit — Certificate Transparency RFC 6962

**来源**：RFC 6962 全文；页面提示该 RFC 已被 RFC 9162 更新/废弃。
**等级**：`RFC_FULL_TEXT_VERIFIED`

关键句：

- §1：`publicly auditable, append-only, untrusted logs of all issued certificates.`
- §3：`A log is a single, ever-growing, append-only Merkle Tree of such certificates.`
- §2.1.2：`Merkle consistency proofs prove the append-only property of the tree.`
- §2.1.1：Merkle audit path 是 `proof that the leaf exists in the tree.`
- §7.3：`Violation of the append-only property is detected by global gossiping`
- §1：`The logs do not themselves prevent misissue`
- §7：`A signed timestamp is not a guarantee that the certificate is not misissued`

边界判断：
- transparency log 证明“某项被记录且日志历史只追加/一致”，并可借助 gossip/多观察者检测分叉视图。
- 它不证明首次写入的内容为真；恶意工具可以一致地写入自洽谎言。
- 对 E2.2，日志可增加事后可审计性，但不能单独提供执行前阻止或执行真实性。

---

## 6. TOCTOU / Context Binding

**来源**：CVA §6 Eq.57–58；本项目 `agent_exec_binding.py` L395–504。
**等级**：`PRIMARY_FULL_TEXT_VERIFIED` + `SOURCE_VERIFIED`

CVA 给出 `ctv≠cte` 与 `Authorized(q,ctv)=1⇏Authorized(q,cte)=1`，说明验证时上下文与执行时上下文可能漂移。

本项目源码的对应措施：
- L395–436：对 grant payload、call、context 取独立 JSON snapshot，并从快照重建对象；
- L438–469：在快照上验签并检查 policy/request/context/schema/freshness；
- L471–480：nonce check-and-consume 加锁；
- L484–504：适配器收到从快照构造的副本，执行后才检查回执；
- L487–488：源码明言这是 `detection after execution`，不能阻止 compromised/faulty adapter 的副作用。

边界判断：快照和 nonce 绑定抑制了调用方对象变异和重放，但没有把适配器真实执行的请求/上下文/输出绑定到执行时可信证据。E2.2 正是在“授权字段全部匹配、真实执行不同”的缝隙中通过。

---

## 7. 综合证据判断

1. **授权证明不能替代执行证据**：CVA 全文直接支持。
2. **回执完整性不能替代执行真实性**：AER-1 草案直接支持；本仓 E2.2 实测给出具体实例。
3. **append-only 日志不能替代事件真实性**：RFC 6962 对 CT 的边界可直接类比。
4. **TEE/远程证明可改变信任锚，但不自动给出语义绑定**：厂商官方页只证明代码/平台/隔离/TCB 等，不证明每次工具调用语义。
5. **TOCTOU 需要执行时绑定**：快照能防调用方对象漂移，不能防持有合法密钥的适配器签自洽谎言。
6. **ZKP 的必要性仍然条件化**：只有要求隐藏执行细节且仍让验证者相信执行关系时才需要；若执行轨迹可公开或 TEE 可验证且可信，ZKP 未必不可替代。
