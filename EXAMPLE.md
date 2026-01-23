# ppputils 使用示例

## format_utils 新功能示例

### 1. 简化导入：from ppputils import print

```python
# 方式1：简化导入（推荐）
from ppputils import print

# 现在所有的print都会自动带时间戳、文件名和行号
print("Hello World")
# 输出: [2026-01-23 14:50:00.123] [example.py:5] Hello World

# 方式2：从format_utils导入（仍然支持）
from ppputils.format_utils import print
print("Hello World")
```

### 2. 带日志级别的print

```python
from ppputils.format_utils import print_with_level

print_with_level("INFO", "这是一条信息")
# 输出: [2026-01-23 14:50:00.123] [INFO] [example.py:3] 这是一条信息

print_with_level("ERROR", "发生错误")
# 输出: [2026-01-23 14:50:00.123] [ERROR] [example.py:6] 发生错误

print_with_level("DEBUG", "调试信息")
# 输出: [2026-01-23 14:50:00.123] [DEBUG] [example.py:9] 调试信息
```

### 3. 带自定义标签的print

```python
from ppputils.format_utils import print_with_tag

print_with_tag("API", "API请求开始")
# 输出: [2026-01-23 14:50:00.123] [API] [example.py:3] API请求开始

print_with_tag("DB", "数据库查询")
# 输出: [2026-01-23 14:50:00.123] [DB] [example.py:6] 数据库查询
```

### 4. 快捷函数

```python
# 从ppputils直接导入（推荐）
from ppputils import print_debug, print_error, print_warning

print_debug("调试信息")
# 输出: [2026-01-23 14:50:00.123] [DEBUG] [example.py:3] 调试信息

print_error("错误信息")
# 输出: [2026-01-23 14:50:00.123] [ERROR] [example.py:6] 错误信息

print_warning("警告信息")
# 输出: [2026-01-23 14:50:00.123] [WARNING] [example.py:9] 警告信息
```

### 5. 带颜色的print

```python
from ppputils.format_utils import print_with_color

print_with_color("red", "错误信息")
print_with_color("green", "成功信息")
print_with_color("yellow", "警告信息")
print_with_color("blue", "信息")
```

### 6. 带前缀的print（原有功能）

```python
from ppputils.format_utils import set_print_with_prefix

set_print_with_prefix("我的应用")
print("重要消息")
# 输出: [2026-01-23 14:50:00.123] | 我的应用 | [example.py:5] 重要消息
```

### 7. 完整示例

```python
# main.py
from ppputils import print, print_debug, print_error, print_warning
from ppputils.format_utils import print_with_level, print_with_tag

def main():
    print("程序启动")
    
    print_with_level("INFO", "开始处理")
    print_with_tag("API", "调用外部API")
    
    try:
        # 一些操作
        print_debug("处理中...")
        print("操作完成")
    except Exception as e:
        print_error(f"发生错误: {e}")
        print_warning("尝试恢复...")

if __name__ == '__main__':
    main()
```

## 输出格式说明

所有print函数都包含以下信息：
- **时间戳**：`[2026-01-23 14:50:00.123]`
- **文件名和行号**：`[example.py:5]`
- **自定义信息**：级别、标签等（根据函数不同）

格式：`[时间戳] [级别/标签] [文件名:行号] 消息内容`
