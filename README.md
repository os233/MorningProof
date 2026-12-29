# MorningProof 🌅
Windows 本地无人值守开发证据复盘器。把明确提供的任务事件和电源见证导入后，生成离线 HTML 或 JSON 报告，不需要账号、数据库、网络服务或额外 Python 依赖。

## 立即体验
Windows PowerShell（Python 3.10+）：
```powershell
python morningproof.py demo.jsonl --output demo-report.html
Start-Process -FilePath .\demo-report.html
python morningproof.py demo.jsonl --format json
python -B -m unittest -v test_morningproof
```
输出文件必须不存在，以免误覆写。没有 --output 时将报告写到标准输出。阈值可根据记录间隔指定 --gap-seconds 120，时钟差容忍 --clock-tolerance-ms 5000；这些不是任务执行预算。

## 复盘结论
- 回执一致：同一任务、候选摘要、开始/终止与传入的通过复核记录一致；**未独立验证记录来源、测试是否真实执行或任务实际成功**。
- 仅自报完成 / 自报失败：有终态记录但不是独立证明。
- 证据不足或冲突：缺终态、候选变化、重复序号、时钟回退、跨启动周期等，不将无证据解释为通过。
- 心跳间隙，以及输入的睡眠/唤醒记录与其时间范围重叠。重叠不是因果证明；如果时钟间隔不一致，就不把墙钟重叠当可靠归因。
- 计算墙钟与单调钟差异时，只在同一 host、boot、stream 内比较，不能靠时间倒退自动决定重试。每项发现带源行号和见证，JSON 保留原始字段的时间/序号而非任意私人原文。

## 输入
UTF-8 JSONL，一行一对象，不允许重复 JSON 键、未知字段或无时区时间。标识符限 ASCII 字母、数字、._:~-；seq 为正整数；mono_ms 为同一采样 stream/boot 中的非负单调钟毫秒。候选由产生记录的一方明确绑定到64位小写 SHA-256；复核记录的 evidence 是声明的摘要，不会自动读取对应文件或认证它。
示例任务开始：
```json
{"schema":1,"host":"computer","boot":"boot1","stream":"worker","seq":1,"wall":"2026-12-30T01:00:00+08:00","mono_ms":1000,"kind":"start","run":"nightly","candidate":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
```
kind 为 start、heartbeat、finish、fail、review、sleep、wake。
review 额外需要 verdict（passed/failed）和 evidence（64位摘要）；sleep/wake 不带 run/candidate，独立电源 stream 与真实 boot ID。详见 DESIGN.md、demo.jsonl。

当前 MVP 不直接读取系统事件日志、Codex/其它代理账本，不提供自动采集、自动派单、唤醒、恢复或命令执行。将自己已有日志显式转出符合规范的数据，源数据保持不变。未来可增加由用户明确选择的本地导出适配器。单个输入限制 8 MiB 与 50,000 记录；HTML 无脚本、无外部资源，支持明暗系统主题及横向滚动表格。
 
## 与已有项目的区别
- journal-offset-map：Linux journal 的墙钟偏移分析。
- nightshift / pstack：长时开发任务执行编排。
MorningProof 不做执行器，关注 Windows 本地跨来源证据复盘和谨慎结论。不声称全网唯一，定位组合来自公开调研，详见 DESIGN.md。