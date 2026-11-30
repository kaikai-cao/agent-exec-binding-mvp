# S5.2-D.1 — 原始资料索引

**阶段**：S5.2-D.1 Formalize Approval–Effect Instance Binding  
**基线**：`4d82ce9c48df64720b2d11d4200016c2bc621c18`（S5.1）  
**分支**：`s5-2-d1-formalize-approval-effect-instance-binding`  
**日期**：2026-11-30  
**纪律**：纯研究审查；未写电路、未改生产代码、未创建实现分支。

---

## 0. 证据等级

- `FULL TEXT`：本阶段读取规范全文或相关完整章节，可定位章节。
- `ABSTRACT`：只读到摘要或报告描述。
- `IMPLEMENTATION`：读取公开实现仓库或内部原始产物。
- `DRAFT`：实现/报告明确为非审计、非生产状态。
- `INFERRED`：本阶段基于资料推导，不冒充文献事实。
- `UNKNOWN`：材料不足。

---

## S1 — RFC 9967

- **标题**：System for Cross-Domain Identity Management (SCIM) Profile for Security Event Tokens (SETs)
- **状态**：RFC 9967，Standards Track，May 2026
- **URL**：https://www.rfc-editor.org/rfc/rfc9967.txt
- **等级**：`FULL TEXT`
- **关键定位**：
  - §1：SET 描述 SCIM provider 已发生的状态变化，接收者不应把 SET 解释为命令；
  - §2.2：`txn` 标识 Provider/底层事务，多个 SET 可共享 txn；`version` 是结果资源 ETag；`data` 包含处理的 SCIM 命令；
  - §2.4.2：`prov:patch:full` 的 data 是 PATCH 命令，Figure 6 显示 `Operations`；无前后状态快照；
  - §2.5.1/§3：异步请求返回 `Set-Txn`，后续 SET 的 `txn` 必须匹配；未定义 `request_ref`；
  - Security/Privacy：SET 仍泄露事件内容给接收者，需按部署保护。
- **用途**：A 方案与 Provider 事件边界依据。

---

## S2 — RFC 7644

- **标题**：System for Cross-domain Identity Management: Protocol
- **URL**：https://www.rfc-editor.org/rfc/rfc7644.txt
- **等级**：`FULL TEXT`
- **关键定位**：
  - §3.5.2：PATCH 成功可返回 200 或 204；PATCH 请求原子处理；
  - §3.5.2.1：添加已存在成员时，可不改变资源并返回成功；
  - §3.5.2.2：删除不存在成员时，可不改变资源并返回成功；
  - §3.7：Bulk `version` 是当前资源版本，可能基于 ETag；
  - PATCH 示例含 `If-Match`。
- **用途**：NO_CHANGE 状态语义依据。

---

## S3 — RFC 8417

- **标题**：Security Event Token (SET)
- **URL**：https://www.rfc-editor.org/rfc/rfc8417.txt
- **等级**：`FULL TEXT`
- **关键定位**：
  - §2.2：`jti` 是 SET 唯一标识，REQUIRED，event feed 内唯一；
  - §2.2：`txn` 是 OPTIONAL unique transaction identifier，用于关联多个相关 JWT；
  - §2.2：`events` 承载 event statements，value 为 JSON object；
  - RFC 8417 未说明 jti 与 txn 可互换。
- **用途**：区分 jti/txn/request_ref 字段语义。

---

## S4 — IETF Idempotency-Key draft-09

- **标题**：The Idempotency-Key HTTP Header Field
- **版本**：`draft-ietf-httpapi-idempotency-key-header-09`
- **日期**：2026-11-21；expires 2027-05-25
- **状态**：Active Internet-Draft；not RFC
- **URL**：https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-idempotency-key-header-09
- **等级**：`FULL TEXT`
- **关键定位**：
  - §2.4：fingerprint 是 `MAY compute`；不同 Key 的请求即使 fingerprint 相同也分别处理；无 fingerprint 时同 Key 异 payload 会被当重复；
  - §2.6：重复且已完成请求 SHOULD 返回与用户意图一致的响应；并发重试 SHOULD 返回 resource conflict；
  - §2.7：同 Key 异 payload SHOULD 422；并发重试 SHOULD 409；
  - 未要求原样返回第一次响应全部 headers。
- **用途**：定义强化 B 基线，不冒充标准默认行为。

---

## S5 — Microsoft Crescent

- **标题/项目**：Crescent: Stronger Privacy for Existing Credentials / crescent-credentials
- **URL**：https://github.com/microsoft/crescent-credentials
- **报告**：https://eprint.iacr.org/2024/2013
- **等级**：`IMPLEMENTATION` + `ABSTRACT/DRAFT`
- **关键定位**：
  - README：生成 JWT/mDL credential possession proof；
  - 可直接发送 proof 而非 credential，部分 claims 保持私有；
  - 支持 selective disclosure、unlinkable presentation proof、RS256 JWT、device-bound JWT、mDL；
  - 明确 disclaimer：代码未安全审计，不应生产使用。
- **用途**：P4 可行性候选，不作为成本或生产结论。

---

## S6 — S5.1 既有结论

- **路径**：`reports/S5.1-high-impact-agent-policy-change-audit.md`
- **等级**：`INFERRED`（内部研究结论）
- **用途**：承接四层 D/A/ST/E 分离、A/B/C 运行时与密码学比较、E 层外部观察点边界。
- **边界**：S5.2-D.1 更聚焦 Approval–Effect 实例绑定，不重开 S5.1 的高影响权限变更总体结论。

---

## S7 — 用户任务包给定场景

- **内容**：两份内容相同但 nonce/request_ref 不同的审批；三方案 A/B/C；六条攻击；四个 P1–P4 性质；停止条件。
- **等级**：任务输入，不作为外部文献证据。
- **用途**：固定研究范围，防止扩展为通用 IAM 状态证明系统。

---

## 覆盖与限制

1. RFC 9967、RFC 7644、RFC 8417、Idempotency-Key draft-09 均为本阶段原文核查。
2. Crescent 仅作 P4 可行性证据，未运行、未 benchmark。
3. 本阶段没有实现 Provider 扩展，没有写电路，没有跑 proof。
4. 所有 A/B/C 覆盖判断均为 `INFERRED`，不能冒充标准承诺或生产测量结果。
5. `request_ref`、`outcome`、状态承诺字段均为研究草案，不是 RFC 9967 现有字段。
