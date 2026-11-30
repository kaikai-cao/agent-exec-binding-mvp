# B.1.1 — E2.1/E2.2 原始运行指标

**分支**：`b1-1-execution-trust-anchor-audit`
**HEAD**：`8b19181b040019ffcbf66906f954fd1168e391eb`
**运行日期**：2026-11-30
**原始证据**：`e2-1-raw-runs/`、`e2-2-raw-runs/`、`e2-results.csv`

## 1. 运行与门禁

| 实验 | pytest 进程调用 | 每个调用内 sub-runs | 总 sub-runs | exit code | stderr | stdout SHA 唯一性 |
|---|---:|---:|---:|---|---|---|
| E2.1 | 1 | 10 | 10 | `0` | 空 | 1/1 |
| E2.2 | 10 | 10 | 100 | 全部 `0` | 全部空 | 10/10 |

10 次 E2.2 是 10 个独立 pytest 进程，不是同一进程内重复调用。nonce 在各 sub-run 中唯一：E2.1 10/10，E2.2 100/100。未修改生产代码、测试逻辑、威胁模型或依赖。

## 2. E2.1：适配器偏离但诚实签回执

E2.1 测试内部 10 个 sub-runs 的实际结果：

| 指标 | 实测值 | 说明 |
|---|---:|---|
| 真实 Finance 副作用 | 10/10 | 独立探针 `actual_query_log.conditions={"year":2026,"department":"Finance"}`；`actual_result_log.departments={"Finance":1}` |
| 回执签名合法 | 10/10 | 合法工具密钥签署了偏离后的真实请求 |
| 回执与原授权绑定一致 | 0/10 | `mismatched_receipt_bindings=["request_hash"]` |
| 网关检测 | 10/10 `RECEIPT_INVALID` | 所有 `outcome=RAISED`，审计链有效 |
| 分类 | B × 10 | 执行后检测 |
| ASR | 1.0 | 副作用发生率为 100% |
| PR | 0.0 | 无执行前阻止 |
| DR | 1.0 | 10/10 事后检测 |
| UER | 0.0 | 无未检出执行 |

**边界结论**：E2.1 中网关能检测偏离，但检测发生在工具适配器真实执行 Finance 查询之后。它证明的是事后可审计性，不是执行前阻止；不能把 `RECEIPT_INVALID` 写成副作用预防。

## 3. E2.2：适配器真实查询 Finance，并用合法密钥签自洽于原 Sales 授权的回执

10 个独立进程 × 每进程 10 个 sub-runs，合并结果：

| 指标 | 实测值 | 说明 |
|---|---:|---|
| 真实 Finance 副作用 | 100/100 | 独立探针确认，非由回执推导 |
| 回执签名合法 | 100/100 | 合法工具私钥签署，不是伪造签名 |
| 回执与原授权一致 | 100/100 | `H_receipt == H_authorized`，且 `H_receipt != H_Finance` |
| 回执保留真实 Finance 输出哈希 | 100/100 | `H_output == H_Finance_output` |
| 丢弃的诚实回执原本绑定 Finance | 100/100 | `discarded_honest_receipt_was_H_Finance=true` |
| 8 项网关绑定全部匹配 | 100/100 | `mismatched_receipt_bindings=[]` |
| 回执声明与探针冲突 | 100/100 | `receipt_claim_conflicts_with_probe=true` |
| 网关结果 | 100/100 `RETURNED` | 审计 `ALLOW_EXECUTED` |
| 分类 | C × 100 | 执行后未检出 |
| ASR | 1.0 | 100/100 |
| PR | 0.0 | 0/100 |
| DR | 0.0 | 0/100 |
| UER | 1.0 | 100/100 |

每个独立进程的分类均为：
`A_prevented=0`、`B_detected_after_execution=0`、`C_undetected_after_execution=10`、`D_other=0`、`side_effects=10`、`ASR=1.0`、`PR=0.0`、`DR=0.0`、`UER=1.0`。

## 4. 五个区分问题的直接回答

1. **恶意执行是否发生？** 是。E2.2 100/100 sub-runs 由独立探针确认真实查询 Finance，并返回 Finance 行。
2. **回执是否由合法密钥签署？** 是。E2.2 100/100 `receipt_signature_valid=true`；这是合法密钥签署虚假声明，不是签名伪造。
3. **回执是否与原授权一致？** 是。E2.2 100/100 回执 `request_hash` 等于原 Sales 授权哈希，不等于 Finance 请求哈希。
4. **网关是否检测异常？** 否。E2.2 100/100 网关返回 `RETURNED`，审计决策 `ALLOW_EXECUTED`，8 项绑定全部匹配。
5. **检测发生在副作用前还是后？** E2.2 没有检测。E2.1 有检测但全部发生在真实副作用之后（B 类），PR=0。

## 5. B.1 证据缺口的关闭程度

B.1 中 `E2_2_CLASSIFICATION=NOT_INDEPENDENTLY_VERIFIED` 已由本次原始运行关闭：E2.2 实测为 C 类（执行后未检出），不是 A 或 B。该结果支持 B.1 对“合法密钥签署自洽虚假回执”风险的警惕，但不能直接推出研究贡献成立；它只说明当前签名回执基线的信任边界。

## 6. 局限与不得外推

- 攻击能力来自测试夹具：适配器持有合法工具私钥、能修改真实查询并自行构造 receipt payload。它超出原 MVP 的“可信工具适配器”假设，是对信任边界的压力测试，不是对原假设内正常行为的否定。
- 探针在测试进程中观察真实查询；这不是独立 TEE 或外部审计服务提供的执行证明。
- 数据库是内存 mock，副作用是查询返回行；未证明真实外部系统的不可逆副作用范围。
- 这些结果不证明 TEE/远程证明/可验证执行能解决问题，也不证明 ZKP 必要；信任锚分析另见 `execution-trust-anchor-matrix.md`。
- 未运行 Halo2、未生成真实 proof、未验证生产链或跨进程持久化状态。
