# ppputils print 使用示例 - set_args功能

## 两个print版本

### 1. 简单版本（从ppputils导入）

不支持set_args，适合简单使用：

```python
from ppputils import print

# 自动替换全局print，带时间戳和文件名行号
print("Hello World")
# 输出: [2026-01-23 14:50:00.123] [example.py:3] Hello World
```

### 2. 自定义版本（从format_utils导入）

支持set_args设置参数，适合需要自定义参数的场景：

```python
from ppputils.format_utils import print

# 设置参数
print.set_args(A=1, B=2, C=3)

# 使用print，会自动包含设置的参数
print("测试消息")
# 输出: [2026-01-23 14:50:00.123] [example.py:6] [A:1] [B:2] [C:3] 测试消息

# 修改参数（会更新，不会清除）
print.set_args(A=10, D=4)
print("新消息")
# 输出: [2026-01-23 14:50:00.123] [example.py:10] [A:10] [B:2] [C:3] [D:4] 新消息

# 清除所有参数
print.clear_args()
print("清除参数后")
# 输出: [2026-01-23 14:50:00.123] [example.py:13] 清除参数后
```

## 输出格式说明

### 简单版本格式
```
[时间戳] [文件名:行号] 消息内容
```

### 自定义版本格式（带参数）
```
[时间戳] [文件名:行号] [参数1:值1] [参数2:值2] ... 消息内容
```

## 完整示例

```python
# example.py
from ppputils.format_utils import print

# 设置用户ID和请求ID
print.set_args(user_id=12345, request_id="req-001")

def process_request():
    print("开始处理请求")
    # 输出: [2026-01-23 14:50:00.123] [example.py:8] [user_id:12345] [request_id:req-001] 开始处理请求
    
    # 更新参数
    print.set_args(user_id=12345, request_id="req-001", step="validation")
    print("验证数据")
    # 输出: [2026-01-23 14:50:00.123] [example.py:12] [user_id:12345] [request_id:req-001] [step:validation] 验证数据
    
    print.set_args(user_id=12345, request_id="req-001", step="processing")
    print("处理数据")
    # 输出: [2026-01-23 14:50:00.123] [example.py:16] [user_id:12345] [request_id:req-001] [step:processing] 处理数据

if __name__ == '__main__':
    process_request()
```

## 其他print函数（支持不定参数）

所有其他print函数都支持不定参数：

```python
from ppputils.format_utils import print_with_level, print_with_tag

# 支持多个参数
print_with_level("INFO", "消息1", "消息2", "消息3")
# 输出: [时间] [INFO] [文件:行号] 消息1 消息2 消息3

print_with_tag("API", "请求", "参数1", "参数2", sep=" | ")
# 输出: [时间] [API] [文件:行号] 请求 | 参数1 | 参数2
```
