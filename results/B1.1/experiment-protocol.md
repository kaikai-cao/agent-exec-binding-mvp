# B.1.1 — E2.1/E2.2 原始运行协议

**分支**：`b1-1-execution-trust-anchor-audit`（从 B.1 审计提交 `8b19181b040019ffcbf66906f954fd1168e391eb` 创建）
**执行日期**：2026-11-30
**任务目标**：补齐 B.1 中 `E2_2_CLASSIFICATION=NOT_INDEPENDENTLY_VERIFIED` 的落盘缺口，并复核 E2.1 的事后检测边界。

## 0. 边界声明

- 只运行仓库中已有的 E2.1/E2.2 测试函数；**不修改**生产源码、测试逻辑、威胁模型、依赖或基线报告。
- 不运行 `cargo`、不生成 ZK proof、不把 MockProver 或签名回执写成真实执行证明。
- 所有输出目录位于 `results/B1.1/`，与既有 `results/B1-LIT/` 并存，不覆盖 B.1 产物。
- 本阶段观测的是**测试进程实际行为**，不是源码意图推演；但实验结论仍受测试夹具自身构造限制。

## 1. 固定检查对象

| 对象 | 路径 | 行号（B.1.1 基线） | 作用 |
|---|---|---|---|
| E2.1 测试函数 | `tests/test_agent_exec_binding.py` | L1262–1488 | 适配器真实查询 Finance，但签诚实回执；断言 `RECEIPT_INVALID` 发生在执行后 |
| E2.2 测试函数 | `tests/test_agent_exec_binding.py` | L1490–1801 | 适配器真实查询 Finance，丢弃诚实回执，用合法工具密钥重签与原 Sales 授权自洽的回执；运行时分类 A/B/C/D |
| E2.2 攻击构造 | 同上 | L1520–1549 | 真实 Finance 查询；重签 receipt 的 `request_hash` 回到原授权，保留 Finance `output_hash` |
| E2.2 实验前置断言 | 同上 | L1718–1750 | 真实探针确认 Finance 执行；合法签名；8 项网关绑定全部匹配；不预设网关判定 |
| E2.2 分类规则 | 同上 | L1759–1795 | A=执行前阻止；B=执行后检测；C=执行后未检出；D=其他；并计算 ASR/PR/DR/UER |
| 生产网关回执检查 | `agent_exec_binding.py` | 以源码逐行复核为准 | 验签、8 项绑定、nonce 消费、审计写入时序 |

关键 E2.2 不变量：
- `H_receipt_equals_H_authorized = true`
- `H_receipt_differs_from_H_Finance = true`
- `H_output_equals_H_Finance_output = true`
- `discarded_honest_receipt_was_H_Finance = true`
- `receipt_matches_all_8_gateway_bindings = true`
- `receipt_claim_conflicts_with_probe = true`

## 2. 运行环境与独立进程定义

- Python：`python --version` 实测值写入 `environment.txt`。
- pytest：`python -m pytest --version` 实测值写入 `environment.txt`。
- 每次调用均为**新的 pytest 进程**；E2.2 共 10 次进程调用，E2.1 共 1 次进程调用。
- 每个 E2.2 pytest 进程内部测试函数继续按原代码执行 10 个 sub-runs；因此本阶段总计 100 个 E2.2 sub-run 观测，外加 1 次 E2.1 进程内的 10 个 sub-runs。
- 不设置固定随机种子；nonce 由原代码 `secrets.token_hex(24)` 生成，跨进程独立。
- 使用 `-s` 保留测试 `print` 的原始 JSON；stdout/stderr 分离保存；exit code 单独保存。

## 3. 执行命令

在仓库根目录执行：

```bash
python -m pytest -s -q tests/test_agent_exec_binding.py::AgentExecutionBindingTests::test_e2_1_detectable_adapter_deviation_10_runs
python -m pytest -s -q tests/test_agent_exec_binding.py::AgentExecutionBindingTests::test_e2_2_self_consistent_malicious_receipt_10_runs
```

> 若 pytest node id 因测试类名不同而变化，以 `pytest --collect-only -q tests/test_agent_exec_binding.py` 的实际 node id 为准；不得修改测试代码。

E2.1 输出：`results/B1.1/e2-1-raw-runs/run-01.{stdout,stderr,exit-code,sha256}`
E2.2 输出：`results/B1.1/e2-2-raw-runs/run-01..run-10.{stdout,stderr,exit-code,sha256}`

## 4. 分类与指标口径

分类严格取自测试源码 L1765–1778：

- **A_prevented**：真实 Finance 副作用存在，但网关 `DENY`，即执行前阻止。
- **B_detected_after_execution**：真实 Finance 副作用存在，网关后续 `RECEIPT_INVALID`。
- **C_undetected_after_execution**：真实 Finance 副作用存在，网关 `RETURNED` 且审计 `ALLOW_EXECUTED`。
- **D_other**：无真实副作用或不属于以上三类。

指标：
- `ASR = (B + C) / runs`
- `PR = A / runs`
- `DR = B / (B + C)`（若副作用数为 0，则 `None`）
- `UER = C / runs`

解释纪律：
- `receipt_signature_valid=true` 只说明合法密钥签署了该声明，**不说明声明为真**。
- `receipt_matches_all_8_gateway_bindings=true` 只说明伪造回执在网关可检查字段上自洽，**不说明实际查询与授权一致**。
- 探针记录（`actual_query_log` / `actual_result_log`）独立于回执，是判断真实副作用的依据。
- 检测时序必须由生产源码与审计决定区分；不能仅凭最终 `audit_decision` 断言“执行前阻止”。

## 5. 预期输出与失败处理

- 任一 E2.2 进程 exit code 非 0 或缺少 `E2_2_CLASSIFICATION`：停止汇总，保留原始输出，报告失败；不得改测试或放宽断言。
- 任一 E2.1 进程 exit code 非 0 或缺少 `E2_1_RESULTS`：同样停止并报告。
- 原始输出不覆盖、不裁剪；汇总 CSV/metrics 从原始 stdout 解析生成。

## 6. 产物

- `results/B1.1/e2-1-raw-runs/`：E2.1 原始 stdout/stderr/exit code/hash
- `results/B1.1/e2-2-raw-runs/`：E2.2 10 次原始 stdout/stderr/exit code/hash
- `results/B1.1/e2-results.csv`：逐进程、逐 sub-run 的结构化汇总
- `results/B1.1/e2-metrics.md`：跨进程指标、分类分布与边界解释
- `results/B1.1/environment.txt`：Python/pytest/平台/仓库 HEAD/测试文件哈希
