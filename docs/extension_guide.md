# SecDoc 扩展指南

本指南只描述当前代码库的真实扩展方式，不保留旧版本已经失效的设计说明。

---

## 1. 扩展入口总览

当前最常见的扩展点有四个：

1. 新增插件
2. 扩展结构化字段识别
3. 新增文件处理器
4. 调整脱敏策略

---

## 2. 新增插件

插件目录：

```text
plugins/
```

插件基类和加载器：

- [scanner/plugin_interface.py](/Users/cjw/code/my-git/new/sec_doc/scanner/plugin_interface.py:1)

### 2.1 最简单的插件

```python
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="demo_secret",
    type="demo_secret",
    description="Demo secret pattern",
    priority=50,
)
class DemoSecretPlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'demo_[A-Za-z0-9]{16,}')
    ]
```

要点：

- 文件放到 `plugins/`
- 类继承 `DetectorPlugin`
- 用 `@rule(...)` 声明元数据
- `_patterns` 可以是：
  - `re.Pattern`
  - `(pattern, confidence)`
  - `(pattern, use_capture_group_bool)`

### 2.2 需要额外校验时

实现 `_validate()`：

```python
def _validate(self, value: str) -> bool:
    return len(value) >= 20
```

### 2.3 需要完全自定义匹配时

直接重写 `detect()`。

当前项目里这些插件都属于这个层级：

- `api_key`
- `sensitive_key`
- `id_card`

---

## 3. 结构化字段扩展

这是当前项目最重要的扩展点。

### 3.1 现有行为

对于：

- `password: xxx`
- `API_KEY=xxx`
- `"jwt_secret": "xxx"`
- `DB_PASSWORD = "xxx"`

处理器会优先构造 `key + value` 上下文，然后跑插件规则。

实现位置：

- [utils/common.py](/Users/cjw/code/my-git/new/sec_doc/utils/common.py:1)
- [handlers/config_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/config_handler.py:1)
- [handlers/code_handler.py](/Users/cjw/code/my-git/new/sec_doc/handlers/code_handler.py:1)

### 3.2 如何扩展更多结构化 key

最直接的做法是扩展：

- [plugins/sensitive_key.py](/Users/cjw/code/my-git/new/sec_doc/plugins/sensitive_key.py:1)

例如把新的 key 名加入 `_SENSITIVE_KEYS`：

```python
_SENSITIVE_KEYS = [
    ...,
    "new_secret_key",
    "service_token",
]
```

如果新的 key 需要不同的值规则，不建议把所有逻辑都堆在 `sensitive_key` 里。更好的做法是：

1. 保留 `sensitive_key` 处理通用敏感键
2. 新增一个专用插件处理该类值

---

## 4. 新增文件处理器

处理器目录：

```text
handlers/
```

当前处理器：

- `PlainTextHandler`
- `JsonHandler`
- `YamlHandler`
- `TomlHandler`
- `IniHandler`
- `EnvHandler`
- `CodeHandler`
- `DocxHandler`
- `XlsxHandler`
- `PptxHandler`

### 4.1 新增处理器的最低要求

处理器通常需要实现：

- `load()`
- `scan()`
- `redact()`
- `save()`
- `process()`

### 4.2 注册新处理器

修改：

- [file_dispatcher.py](/Users/cjw/code/my-git/new/sec_doc/file_dispatcher.py:1)

需要同步两处：

1. `FILE_TYPE_MAP`
2. `HANDLER_CLASSES`

示例：

```python
FILE_TYPE_MAP[".xml"] = ("config", "XmlHandler")
HANDLER_CLASSES["XmlHandler"] = XmlHandler
```

---

## 5. 扩展脱敏策略

统一脱敏实现现在在：

- [utils/redaction.py](/Users/cjw/code/my-git/new/sec_doc/utils/redaction.py:1)

如果要新增策略：

1. 在 [scanner/models.py](/Users/cjw/code/my-git/new/sec_doc/scanner/models.py:1) 的 `RedactionStrategy` 增加枚举
2. 在 `utils/redaction.py` 的 `apply_redaction()` 增加对应分支
3. 如有必要，同步 CLI 可选项

当前 `structured_full_value=True` 会触发整段值全遮挡，这是结构化字段的特殊规则，不建议随意去掉。

---

## 6. 插件设计建议

### 6.1 什么时候用 `DetectorPlugin` 默认实现

适合：

- 单纯正则
- 正则 + `_validate`
- 正则 + `_exclude`

### 6.2 什么时候重写 `detect()`

适合：

- 多模式不同置信度
- 复杂捕获组
- 需要根据上下文重建 span
- 需要在格式合法但校验不通过时保留低置信度命中

---

## 7. 当前插件差异

### `id_card`

不是“只保留校验成功”。

当前策略是：

- 日期结构合法 + 校验码正确：高置信度
- 日期结构合法 + 校验码错误：低置信度

这是为了减少漏报。

### `sensitive_key`

这是结构化字段识别的核心插件之一。

当前覆盖的 key 范围包括：

- `password`
- `token`
- `jwt_secret`
- `api_key`
- `aws_secret_access_key`
- `github_token`
- 等等

### `url`

当前只识别“带敏感特征”的 URL，例如：

- 含嵌入凭据
- 含敏感关键词

---

## 8. 修改后如何验证

### 8.1 跑自动化测试

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python -m unittest tests.test_redaction_behavior
```

### 8.2 跑全量 fixtures

```bash
python scripts/run_fixture_redact.py
```

### 8.3 直接用 CLI 指定输出目录

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python main.py redact tests/fixtures -o /tmp/secdoc_verify -r -s mask -v
```

---

## 9. 当前扩展边界

- 结构化字段优先本地插件，不优先 Presidio
- 当前目标偏向减少漏报，不追求最小误报
- Office handler 只处理文本，不做 OCR
- `scan` 命令和 `redact` 命令共用统一处理路径
