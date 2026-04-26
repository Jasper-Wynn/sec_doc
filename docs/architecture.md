# SecDoc 技术架构

## 1. 项目定位

`sec_doc` 是一个面向多种文件格式的敏感信息扫描与脱敏工具。

当前目标不是“尽量少报”，而是：

- 配置文件和代码中的结构化敏感值尽量不漏报
- 只要识别器命中，就执行脱敏
- 对 `key-value` 场景优先使用本地插件规则
- 对结构化敏感值优先整段脱敏，而不是只遮局部子串

---

## 2. 当前架构

```mermaid
flowchart TD
    CLI["cli.py / main.py"]
    Dispatcher["file_dispatcher.py"]
    Handlers["handlers/*"]
    Engine["scanner/presidio_engine.py"]
    Plugins["plugins/*"]
    Reports["report_generator.py"]

    CLI --> Dispatcher
    CLI --> Reports
    Dispatcher --> Handlers
    Handlers --> Engine
    Engine --> Plugins
```

### 2.1 CLI 层

- `main.py` 只负责启动 `cli.py`
- `cli.py` 提供两个命令：
  - `scan`
  - `redact`
- 两个命令共享统一执行路径：
  - 收集文件
  - 初始化引擎
  - 逐文件处理
  - 输出 summary
  - 生成 report

### 2.2 调度层

[file_dispatcher.py](/Users/cjw/code/my-git/new/sec_doc/file_dispatcher.py:1) 维护：

- `FILE_TYPE_MAP`
- `HANDLER_CLASSES`
- `get_handler()`
- `process_file()`

当前不再做按类别动态导入，处理器注册是显式映射，便于调试。

### 2.3 处理层

处理器分为四类：

- [handlers/plaintext_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/plaintext_handler.py:1)
- [handlers/config_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/config_handler.py:1)
- [handlers/code_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/code_handler.py:1)
- [handlers/office_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/office_handler.py:1)

共享辅助逻辑在 [handlers/common.py](/Users/cjw/code/my-git/new/sec_doc/handlers/common.py:1)。

### 2.4 引擎层

[scanner/presidio_engine.py](/Users/cjw/code/my-git/new/sec_doc/scanner/presidio_engine.py:1) 是核心扫描与脱敏引擎。

职责：

- 加载插件
- 把插件桥接到 Presidio
- 合并 Presidio 与插件结果
- 做精简去重
- 对文本执行脱敏

### 2.5 插件层

[scanner/plugin_interface.py](/Users/cjw/code/my-git/new/sec_doc/scanner/plugin_interface.py:1) 提供：

- `@rule`
- `DetectorPlugin`
- `PluginLoader`

当前插件列表：

- `phone`
- `id_card`
- `bank_card`
- `api_key`
- `password`
- `jwt`
- `sensitive_key`
- `url`

---

## 3. 当前识别策略

## 3.1 普通文本

普通文本、Office 文本节点、非结构化字符串默认走：

- 插件识别
- Presidio 内置识别器

然后按 span 去重。

## 3.2 配置文件与代码中的结构化字段

这是当前实现最重要的特殊路径。

对于这类结构：

- `password: xxx`
- `API_KEY=xxx`
- `"jwt_secret": "xxx"`
- `DB_PASSWORD = "xxx"`

当前策略是：

1. 先按 `key + value` 组合跑插件规则
2. 只要插件命中，就把整段 `value` 视为敏感值
3. 只有插件完全没命中，才回退给 Presidio / 普通文本扫描

这套逻辑在：

- [handlers/common.py](/Users/cjw/code/my-git/new/sec_doc/handlers/common.py:1)
- [handlers/config_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/config_handler.py:1)
- [handlers/code_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/code_handler.py:1)

## 3.3 身份证策略

[plugins/id_card.py](/Users/cjw/code/my-git/new/sec_doc/plugins/id_card.py:1) 当前是“两层命中”：

- 校验码正确：高置信度命中
- 校验码错误但生日结构合法：低置信度命中

这样做是为了减少漏报，尤其是 Excel / 配置测试数据里常见的“格式像身份证，但校验位不规范”的场景。

---

## 4. 当前脱敏策略

统一字符串脱敏逻辑在 [redaction_utils.py](/Users/cjw/code/my-git/new/sec_doc/redaction_utils.py:1)。

支持策略：

- `mask`
- `full`
- `partial`
- `hash`
- `replace`

### 4.1 普通 `mask`

默认保留部分首尾字符。

### 4.2 结构化整段值脱敏

如果匹配来自结构化 `key-value` 场景，并且 metadata 中标记了：

- `structured_full_value = True`

则即使 CLI 传的是 `mask`，也会对整段值执行全遮挡。

例如：

- `password: SuperSecret123!` -> `password: ***************`
- `jwt_secret: my_jwt_secret_key_12345` -> `jwt_secret: ***********************`

---

## 5. 去重逻辑

当前去重比旧版本更简单：

- 不再依赖插件 `priority` 决定是否脱敏
- 不再靠权重淘汰命中
- 只对完全相同的 span 去重

这意味着：

- 只要命中，就会参与脱敏
- 不同 span 的结果会尽量保留

这更符合当前“宁可多报，不要漏报”的目标。

---

## 6. Office 文件处理说明

### 6.1 DOCX

- 扫描按 paragraph 聚合文本
- 替换时按 run 位置回写
- 尽量保留样式

### 6.2 XLSX

- 按字符串单元格逐格扫描
- 当前 fixture 中两条身份证号都应被脱敏

### 6.3 PPTX

- 按 text frame 的 paragraph 扫描
- 按 run 回写文本

---

## 7. 代码组织现状

当前分支已经完成过一轮结构收敛：

- CLI 主流程已统一
- handler 注册已显式化
- Office handler 重复代码已压缩
- Config / Code handler 的结构化扫描逻辑已统一
- 报告生成和插件加载代码已简化
- 生成文件已通过 `.gitignore` 排除

---

## 8. 已知边界

- 当前目标偏向少漏报，不是最小误报
- `sensitive_key` 会主动覆盖大量结构化字段
- `scan` 命令仍复用处理流程，语义更接近“扫描并生成报告”，不是完全隔离的 dry-run 引擎路径
- Office 场景仍然主要处理文本内容，不处理图片 OCR

---

## 9. 关键文件索引

- [main.py](/Users/cjw/code/my-git/new/sec_doc/main.py:1)
- [cli.py](/Users/cjw/code/my-git/new/sec_doc/cli.py:1)
- [file_dispatcher.py](/Users/cjw/code/my-git/new/sec_doc/file_dispatcher.py:1)
- [handlers/common.py](/Users/cjw/code/my-git/new/sec_doc/handlers/common.py:1)
- [handlers/config_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/config_handler.py:1)
- [handlers/code_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/code_handler.py:1)
- [handlers/office_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/office_handler.py:1)
- [scanner/presidio_engine.py](/Users/cjw/code/my-git/new/sec_doc/scanner/presidio_engine.py:1)
- [scanner/plugin_interface.py](/Users/cjw/code/my-git/new/sec_doc/scanner/plugin_interface.py:1)
- [plugins/id_card.py](/Users/cjw/code/my-git/new/sec_doc/plugins/id_card.py:1)
- [plugins/sensitive_key.py](/Users/cjw/code/my-git/new/sec_doc/plugins/sensitive_key.py:1)
- [redaction_utils.py](/Users/cjw/code/my-git/new/sec_doc/redaction_utils.py:1)
