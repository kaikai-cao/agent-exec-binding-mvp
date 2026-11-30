# B.2.1 — 原始资料索引

**阶段**：B.2.1 关键近邻深审与最小安全目标定型  
**检索/核查日期**：2026-11-30  
**证据分级**：

- `FULL_TEXT_VERIFIED`：已取得并阅读原始全文，结论可定位到 PDF 页/章节/图/算法。
- `ABSTRACT_ONLY`：仅取得官方摘要或元数据；不得用于强 NO 判断。
- `PREVIOUS_FULL_TEXT_VERIFIED`：B.1/B.2 已按原始全文核查，本阶段沿用其定位，不重新声称本阶段独立全文读取。
- `UNKNOWN`：本阶段未取得可核验证据。

本阶段 PDF 均在仓库外临时目录读取，未加入提交；只把结论与定位写入本文件。

---

## S1 — MtDB（独立深审对象）

- **标题**：MtDB: A Decentralized Multi-Tenant Database for Secure Data Sharing
- **作者**：Showkot Hossain, Wenyi Tang, Changhao Chenli, Haijian Sun, WenZhan Song, Seokki Lee, Mic Bowman, Taeho Jung
- **年份/状态**：2025，IEEE Blockchain 2025，pp.79–86，DOI `10.1109/Blockchain67634.2025.00020`
- **官方元数据**：https://eprint.iacr.org/2025/2034
- **全文来源**：https://par.nsf.gov/servlets/purl/10673166 （NSF PAR 开放获取全文，734,148 B）
- **等级**：`FULL_TEXT_VERIFIED`
- **获取限制说明**：IACR ePrint PDF 端点被 Cloudflare 安全验证拦截；本阶段未冒充已读取 ePrint PDF。全文来自 NSF PAR 的开放版本，标题/作者/IEEE Blockchain 2025 状态与 ePrint 元数据、NSF 书目页交叉一致。
- **证据定位**：
  - PDF 页 1（印刷页 79）：Abstract；§I Introduction；Fig.1。
  - PDF 页 2（印刷页 80）：§II Related Work；贡献列表；代码链接。
  - PDF 页 3（印刷页 81）：§III-A IPFS；§III-B Blockchain and Smart Contract；§III-C TEE；§IV-A Distributed Multi-Tenant Database Management；§IV-B System Components。
  - PDF 页 4（印刷页 82）：Fig.2；元数据清单；§IV-C MtDB Dataflow；§IV-D Threat Model 开头。
  - PDF 页 5（印刷页 83）：§IV-D 威胁模型续；§V-A Secure Metadata Sharing；§V-B Delta-based Index Management；Algorithm 1。
  - PDF 页 6（印刷页 84）：Fig.3 Query Rewriter；Algorithm 2；§V-C TEE-Enforced Owner-defined Access Control。
  - PDF 页 7（印刷页 85）：§V-C 续；§VI Evaluation；Fig.4。
  - PDF 页 8（印刷页 86）：§VII Conclusion。
- **本阶段用途**：回答任务一 10 个问题；深审授权—查询改写—执行绑定与 TEE/区块链/IPFS 的职责边界。

---

## S2 — EnclaveDB（近邻对照 1）

- **标题**：EnclaveDB: A Secure Database using SGX
- **作者**：Christian Priebe, Kapil Vaswani, Manuel Costa
- **年份/状态**：2018，IEEE S&P 2018，pp.264–278，DOI `10.1109/SP.2018.00025`
- **全文来源**：https://www.microsoft.com/en-us/research/wp-content/uploads/2018/02/enclavedb.pdf
- **出版物页面**：https://www.microsoft.com/en-us/research/publication/enclavedb-a-secure-database-using-sgx/
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：
  - PDF 页 1–2：§I Introduction；预编译 stored procedure、安全通道、加密参数、查询结果、日志 freshness。
  - PDF 页 2：§II-A Enclaves；sealing 与 remote attestation；quote/measurement。
  - PDF 页 3：§III Threat Model；控制全软件栈、重放/分叉/乱序调用对手；客户端与 KMS 可信。
  - PDF 页 4：§IV-B Query compilation and loading；查询是 enclave measurement 的一部分；增删查询需离线重新部署，trusted loader 是 future work。
  - PDF 页 5：§IV-C Transaction processing；过程名、参数位置与类型嵌入 native binary 元数据；AEAD 参数含 position/type/nonce 防重放；TxExecute 验证请求。
  - PDF 页 5–6：§IV-D Key management；KMS 按 measurement 提供 DK。
  - PDF 页 6–10：§V 日志完整性与 freshness 协议。
  - PDF 页 11：§VII Multi-party SQL；授权用户、预定义存储过程、访问控制和机密性目标；公钥嵌入 trusted kernel binary，RA 比对 measurement。
- **本阶段用途**：判定 TEE 内“授权请求—网关提交请求—预编译执行体”绑定已做到什么；识别其静态查询集与硬件信任根限制。

---

## S3 — CorrectDB（近邻对照 2）

- **标题**：CorrectDB: SQL Engine with Practical Query Authentication
- **作者**：Sumeet Bajaj, Radu Sion
- **年份/状态**：2013，PVLDB 6(7):529–540，DOI `10.14778/2536349.2536353`
- **全文来源**：https://vldb.org/pvldb/vol6/p529-bajaj.pdf
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：
  - PDF 页 2：§2.2 Query Authentication Requirements；correctness 与 completeness 定义。
  - PDF 页 2：§2.3 Security Components；SCPU、MHT、ADS/VO 机制；service provider 不可信。
  - PDF 页 4：§4 The Case for Trusted Hardware；访问控制可在 SCPU 内执行；合规策略可在运行时由 SCPU 执行。
  - PDF 页 5：§5 CorrectDB Architecture；ADS root hash 存于 SCPU；Fig.2 查询与验证步骤。
  - PDF 页 7：§5.6 Client Side Verification；`D(R)=H(Cid||Qc||Nonce||H(t1)||...||H(tr))`，SCPU 签名；nonce 防结果重放。
  - PDF 页 7：§5.7 Database Updates；B+-Tree 与 MHT ADS 由 SCPU 修改。
- **本阶段用途**：判定“同一查询实例绑定”在 TEE+SCPU 信任模型下已经达到何种强度；识别它不证明策略满足性、Agent 委托链和隐藏 witness 的边界。

---

## S4 — ZKSQL（E1 基线）

- **标题**：ZKSQL: Verifiable and Efficient Query Evaluation with Zero-Knowledge Proofs
- **作者**：Xiling Li, Chenkai Weng, Yongxin Xu, Xiao Wang, Jennie Rogers
- **年份/状态**：2023，PVLDB 16(8):1804–1816，DOI `10.14778/3594512.3594513`
- **URL**：https://www.vldb.org/pvldb/vol16/p1804-li.pdf
- **等级**：`PREVIOUS_FULL_TEXT_VERIFIED`（B.2 已核查）
- **证据定位**：§1 p.1804；§3.1 p.1807；§4.1 Theorems 4.1–4.2 pp.1810–1811；§5.4 p.1814；Table 3 p.1813。
- **关键事实**：查询与 DAG 是公开输入；证明数据所有者对承诺库的查询执行正确；无 Agent/授权/委托/恶意执行代理模型。

---

## S5 — PoneglyphDB（E1 基线）

- **标题**：PoneglyphDB: Efficient Non-interactive Zero-Knowledge Proofs for Arbitrary SQL-Query Verification
- **作者**：Binbin Gu, Juncheng Fang, Faisal Nawab
- **年份/状态**：2025，SIGMOD / PACMMOD 3(1), Article 63，DOI `10.1145/3709713`，arXiv:2411.15031
- **URL**：https://arxiv.org/pdf/2411.15031 ；https://par.nsf.gov/servlets/purl/10611627
- **等级**：`PREVIOUS_FULL_TEXT_VERIFIED`（B.2 已核查）
- **证据定位**：§1 p.1；§3.1–3.3 pp.3–4；§3.4 p.5；§5.4 Table 4 p.13。
- **关键事实**：证明者对承诺库执行查询，客户端验证结果；访问控制明确需外部组合；Merkle 更新仅为 future work；无 Agent/会话/能力绑定。

---

## S6 — TruthTable（E1 近邻，摘要级）

- **标题**：TruthTable: Verifiable and Efficient Query Evaluation with Zero-Knowledge Proofs（按 B.2 记录）
- **等级**：`ABSTRACT_ONLY`
- **限制**：官方 ePrint PDF 被 Cloudflare 拦截，本阶段与 B.2 均未取得全文；不得据此给出强 NO 判断。
- **可用性**：只能说明摘要声明支持 verifier 指定 SQL 在 prover 承诺库上的正确执行；不能据此断言其授权/绑定能力缺失。

---

## S7 — zkQuery（E1 近邻，摘要级）

- **标题**：zkQuery（IEEE TIFS）
- **等级**：`ABSTRACT_ONLY`
- **限制**：闭源/机构页仅摘要；不得用于强 NO 判断。
- **可用性**：只能说明摘要声明公开可验证查询结果与 ZK confidentiality；隐藏对象、授权绑定与 Agent 角色 UNKNOWN。

---

## S8 — CVA（A 线基线）

- **标题**：Cryptographically verifiable authorization for autonomous AI agents: a falsifiable hypothesis and proof of concept
- **作者**：M. Llambí-Morillas, D. Fernández-Fernández
- **年份/状态**：2026，Frontiers in Computer Science 8:1966725，DOI `10.3389/fcomp.2026.1966725`
- **URL**：https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1966725/full
- **等级**：`PREVIOUS_FULL_TEXT_VERIFIED`（B.1/B.1.1 已核查）
- **证据定位**：Abstract；§1 Eq.8；§4.5 Eq.43；§5.2；§6 Eq.56；§7；§8。
- **关键事实**：形式化 principal/request/context/policy 授权证明；runtime execution binding 明确 Open；无 DB 查询结果证明。

---

## S9 — NiyamAI（A 线近邻）

- **标题**：NiyamAI - An Intent-Bound AI Agent with Cryptographically Verifiable Guardrails using Zero-Knowledge Proofs
- **年份/状态**：2026，arXiv:2608.07167 v2
- **URL**：https://arxiv.org/abs/2608.07167
- **等级**：`PREVIOUS_FULL_TEXT_VERIFIED`（B.2 已核查）
- **证据定位**：Abstract；§3.1。
- **关键事实**：Intent Contract + SHA-256 commitment；zkSNARK 证明策略评估后才执行；无 DB 查询结果证明。

---

## S10 — PostgreSQL RLS/ABAC（执行端授权基线）

- **等级**：`PREVIOUS_FULL_TEXT_VERIFIED`（B.2 已核查）
- **证据定位**：B.2 `primary-source-index.md` W40。
- **关键事实**：策略在 DB 内逐行强制；共享 DB 账号使真实 Agent 主体不一定传播到 DB 执行端。

---

## 源证据覆盖结论

1. 三个关键近邻系统（MtDB、EnclaveDB、CorrectDB）均已取得原始全文；MtDB 不是摘要级判断。
2. E1 代表工作 ZKSQL/PoneglyphDB 为 B.2 已核实的全文证据；TruthTable/zkQuery 仍摘要级。
3. A 线代表 CVA/NiyamAI 为 B.1/B.2 已核实全文证据。
4. 任何 `ABSTRACT_ONLY` 工作均不用于强 NO 判断；任何 UNKNOWN 均按未知处理，不写成“论文没有”。
