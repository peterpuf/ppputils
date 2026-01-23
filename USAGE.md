# ppputils 使用说明

## format_utils 模块使用方式

### ⚠️ 重要说明：一次导入，全局生效

**关键点：只要在一个文件中导入 `format_utils`，全局的 `print` 就会被自动替换，其他文件无需再次导入！**

这意味着：
- ✅ 在项目入口文件（如 `main.py`）中导入一次即可
- ✅ 其他所有模块中的 `print` 都会自动带时间戳
- ✅ 不需要在每个文件中都导入 `format_utils`
- ✅ 即使第三方库中的 `print` 也会带时间戳（因为它们使用的是 `builtins.print`）

### 方式1：自动替换全局print（推荐）

当你导入 `format_utils` 模块时，会自动替换全局的 `print` 函数。

```python
# 方法1：直接导入模块（会自动替换全局print）
from ppputils import format_utils

# 现在所有的print都会自动带时间戳
print("这条消息会带时间戳")
# 输出: [2026-01-23 14:30:45.123] 这条消息会带时间戳

# 方法2：导入print（也会自动替换全局print）
from ppputils.format_utils import print

# 现在所有的print都会自动带时间戳
print("这条消息会带时间戳")
# 输出: [2026-01-23 14:30:45.123] 这条消息会带时间戳

# 即使在其他模块中，print也会带时间戳
import other_module  # other_module中的print也会带时间戳
```

### 实际使用场景示例

```python
# main.py (项目入口文件)
from ppputils.format_utils import print  # 只需要在这里导入一次

print("程序启动")  # 带时间戳

# 导入其他模块
import utils
import api
import models

# utils.py (无需导入format_utils)
def helper_function():
    print("这是utils模块中的print")  # ✅ 自动带时间戳

# api.py (无需导入format_utils)
def api_call():
    print("这是api模块中的print")  # ✅ 自动带时间戳

# models.py (无需导入format_utils)
class User:
    def save(self):
        print("这是models模块中的print")  # ✅ 自动带时间戳
```

**运行 `main.py` 后，所有模块中的 `print` 都会自动带时间戳！**

### 方式2：使用带前缀的print

```python
from ppputils.format_utils import set_print_with_prefix

# 设置前缀
set_print_with_prefix("我的应用")

# 现在所有print都会带时间戳和前缀
print("重要消息")
# 输出: [2026-01-23 14:30:45.123] | 我的应用 | 重要消息
```

## 工作原理说明

### PrintWrapper 类的作用

`PrintWrapper` 是一个包装类，它的作用是：

1. **自动替换全局print**：当模块被导入时，第61行 `print = PrintWrapper()` 会执行
2. **触发__init__方法**：实例化时会自动调用 `__init__`，从而替换 `builtins.print`
3. **可调用对象**：通过 `__call__` 方法，让 `print` 可以像函数一样被调用
4. **防止重复替换**：使用 `_replaced` 标志确保只替换一次

### 为什么需要第61行？

```python
print = PrintWrapper()  # 第61行
```

这行代码的作用：
- **模块加载时执行**：当用户 `from ppputils.format_utils import print` 时，Python会加载整个模块
- **触发自动替换**：执行这行代码会创建 `PrintWrapper` 实例，触发 `__init__` 方法
- **自动替换全局print**：`__init__` 中会执行 `builtins.print = _print_with_timestamp`，从而替换全局print

## 完整使用示例

```python
# 示例1：基本使用
from ppputils.format_utils import print

print("Hello World")
# 输出: [2026-01-23 14:30:45.123] Hello World

# 示例2：在其他模块中使用
# main.py
from ppputils.format_utils import print

def my_function():
    print("函数中的消息")
    # 输出: [2026-01-23 14:30:45.123] 函数中的消息

my_function()

# 示例3：使用前缀
from ppputils.format_utils import set_print_with_prefix

set_print_with_prefix("API")
print("请求开始")
# 输出: [2026-01-23 14:30:45.123] | API | 请求开始

# 示例4：在项目入口处导入一次，全局生效（推荐方式）
# app.py (项目入口文件)
from ppputils.format_utils import print

# 之后所有模块的print都会自动带时间戳
import module1  # module1中的print也会带时间戳（无需在module1中导入）
import module2  # module2中的print也会带时间戳（无需在module2中导入）

# 示例5：验证跨模块自动生效
# main.py
from ppputils.format_utils import print

def main():
    print("main.py中的print")  # 带时间戳
    import utils
    utils.some_function()  # utils.py中的print也会带时间戳

# utils.py (注意：这里没有导入format_utils)
def some_function():
    print("utils.py中的print")  # ✅ 仍然带时间戳！因为全局print已被替换
```

## ip_utils 模块使用方式

`ip_utils` 模块提供了多种获取公网IP的方法，所有方法都会自动过滤掉 `127.0.0.1` 等私有IP地址。

### 方法1：get_pub_ip_fast() - 全球最快获取公网IP（强烈推荐）⭐

**专为全球任何地方优化，速度最快！**

```python
from ppputils.ip_utils import get_pub_ip_fast

# 基本使用（默认超时0.3秒，全球最快）
ip = get_pub_ip_fast()
if ip:
    print(f"我的公网IP: {ip}")
else:
    print("无法获取公网IP")

# 自定义超时时间
ip = get_pub_ip_fast(timeout=0.5)  # 超时0.5秒
```

**特点：**
- ✅ 使用最快的全球CDN服务（Cloudflare、AWS、ipify等）
- ✅ 全球Anycast网络，任何地方都很快
- ✅ 自动过滤私有IP（127.0.0.1、192.168.x.x等）
- ✅ 返回第一个有效结果，速度最快
- ✅ 适合全球任何地方使用

**性能：**
- 通常 < 0.5秒 完成
- 全球CDN覆盖，延迟最低

### 方法2：get_pub_ip() - 快速获取公网IP（标准方法）

使用多个HTTP服务并发查询，返回第一个有效的公网IP。

```python
from ppputils.ip_utils import get_pub_ip

# 基本使用（默认超时0.5秒）
ip = get_pub_ip()
if ip:
    print(f"我的公网IP: {ip}")
else:
    print("无法获取公网IP")

# 自定义超时时间
ip = get_pub_ip(timeout=1.0)  # 超时1秒
```

**特点：**
- 使用多个HTTP服务（全球CDN + 国内服务）并发查询
- 自动过滤私有IP（127.0.0.1、192.168.x.x等）
- 返回第一个有效的公网IP
- 速度快，适合大多数场景

### 方法2：get_pub_ip_with_detail() - 获取详细信息

返回包含地理位置、ISP等详细信息的字典。

```python
from ppputils.ip_utils import get_pub_ip_with_detail

# 获取详细信息
details = get_pub_ip_with_detail()
if details:
    print(f"IP地址: {details.get('ip')}")
    print(f"城市: {details.get('city')}")
    print(f"地区: {details.get('region')}")
    print(f"国家: {details.get('country')}")
    print(f"位置: {details.get('loc')}")
    print(f"ISP: {details.get('org')}")
    print(f"时区: {details.get('timezone')}")
    
    # 不同服务返回的字段可能不同，建议使用get()方法
    print(f"完整信息: {details}")

# 自定义超时
details = get_pub_ip_with_detail(timeout=2.0)
```

**返回的字段（不同服务可能不同）：**
- `ip` / `query` / `ipAddress` / `IPv4`: IP地址
- `city`: 城市
- `region`: 地区/省份
- `country`: 国家代码
- `loc`: 经纬度
- `org`: ISP/组织
- `timezone`: 时区
- `postal`: 邮编

### 方法3：get_ip_by_dns() - 通过DNS查询

通过DNS查询获取公网IP，不依赖HTTP服务。

```python
from ppputils.ip_utils import get_ip_by_dns

ip = get_ip_by_dns()
if ip:
    print(f"通过DNS获取的IP: {ip}")
else:
    print("DNS查询失败（可能需要安装dnspython: pip install dnspython）")
```

**特点：**
- 使用OpenDNS的 `myip.opendns.com` 查询
- 如果未安装 `dnspython`，会尝试使用socket方法
- 自动过滤私有IP

### 方法4：get_pub_ip_stun_method() - STUN协议

使用STUN协议获取公网IP（需要安装pystun）。

```python
from ppputils.ip_utils import get_pub_ip_stun_method

ip = get_pub_ip_stun_method()
if ip:
    print(f"通过STUN获取的IP: {ip}")
else:
    print("STUN方法失败（需要安装: pip install pystun）")
```

**注意：** 需要额外安装 `pystun` 包。

### 方法5：get_pub_ip_upnp_method() - UPnP协议

通过UPnP从路由器获取外网IP（需要路由器支持UPnP）。

```python
from ppputils.ip_utils import get_pub_ip_upnp_method

ip = get_pub_ip_upnp_method()
if ip:
    print(f"通过UPnP获取的IP: {ip}")
else:
    print("UPnP方法失败（需要安装: pip install upnpclient，且路由器需支持UPnP）")
```

**注意：** 需要额外安装 `upnpclient` 包，且路由器需要支持UPnP。

### 方法6：get_public_ip_compare() - 综合比较（推荐用于调试）

同时使用多种方法获取IP，并比较结果和响应时间。

```python
from ppputils.ip_utils import get_public_ip_compare

# 获取所有方法的比较结果
results = get_public_ip_compare(timeout=2.0)

# 遍历结果
for method_name, result in results.items():
    if 'ip' in result:
        ip = result['ip']
        response_time = result.get('response_time', 'N/A')
        print(f"{method_name}: {ip} (响应时间: {response_time}秒)")
        
        # 如果有详细信息
        if 'details' in result:
            details = result['details']
            print(f"  详细信息: {details}")
    elif 'error' in result:
        print(f"{method_name}: 错误 - {result['error']}")

# 示例输出：
# get_pub_ip: 85.234.83.143 (响应时间: 2.021秒)
# get_pub_ip_detail: 85.234.83.143 (响应时间: 2.622秒)
#  详细信息: {'ip': '85.234.83.143', 'city': 'Tokyo', ...}
# get_ip_by_dns: 210.12.23.179 (响应时间: 0.062秒)
```

**返回格式：**
```python
{
    'get_pub_ip': {
        'ip': '85.234.83.143',
        'response_time': 2.021
    },
    'get_pub_ip_detail': {
        'ip': '85.234.83.143',
        'details': {...},  # 详细信息字典
        'response_time': 2.622
    },
    'get_ip_by_dns': {
        'ip': '210.12.23.179',
        'response_time': 0.062
    },
    # 失败的方法会包含 'error' 字段
    'get_pub_ip_stun_method': {
        'error': '...'
    }
}
```

## 完整使用示例

```python
from ppputils.ip_utils import (
    get_pub_ip_fast,  # 最快方法（推荐）
    get_pub_ip,
    get_pub_ip_with_detail,
    get_public_ip_compare
)
from ppputils.format_utils import print  # 使用带时间戳的print

# 示例1：最快获取IP（推荐）
print("正在获取公网IP（最快方法）...")
ip = get_pub_ip_fast(timeout=0.5)
if ip:
    print(f"✓ 公网IP: {ip}")
else:
    print("✗ 获取失败")

# 示例1b：标准方法获取IP
print("\n正在获取公网IP（标准方法）...")
ip = get_pub_ip(timeout=1.0)
if ip:
    print(f"✓ 公网IP: {ip}")
else:
    print("✗ 获取失败")

# 示例2：获取详细信息
print("\n正在获取IP详细信息...")
details = get_pub_ip_with_detail(timeout=3.0)
if details:
    ip = details.get('ip') or details.get('query') or details.get('ipAddress')
    print(f"✓ IP地址: {ip}")
    print(f"  位置: {details.get('city', 'N/A')}, {details.get('country', 'N/A')}")
    print(f"  ISP: {details.get('org', 'N/A')}")

# 示例3：综合比较（用于选择最快的方法）
print("\n正在比较各种方法...")
results = get_public_ip_compare(timeout=2.0)

successful_methods = []
for method, result in results.items():
    if 'ip' in result:
        successful_methods.append({
            'method': method,
            'ip': result['ip'],
            'time': result.get('response_time', 0)
        })

if successful_methods:
    # 按响应时间排序
    successful_methods.sort(key=lambda x: x['time'])
    fastest = successful_methods[0]
    print(f"✓ 最快方法: {fastest['method']} (IP: {fastest['ip']}, 耗时: {fastest['time']:.3f}秒)")
    print(f"  共 {len(successful_methods)} 个方法成功")
else:
    print("✗ 所有方法都失败了")
```

## 注意事项

1. **自动过滤私有IP**：所有方法都会自动过滤掉 `127.0.0.1`、`192.168.x.x`、`10.x.x.x`、`172.16-31.x.x` 等私有IP
2. **网络依赖**：所有方法都需要网络连接，如果网络不通可能返回 `None`
3. **超时设置**：建议根据网络情况设置合适的超时时间
4. **可选依赖**：
   - `get_ip_by_dns()` 推荐安装 `dnspython`（`pip install dnspython`）
   - `get_pub_ip_stun_method()` 需要 `pystun`（`pip install pystun`）
   - `get_pub_ip_upnp_method()` 需要 `upnpclient`（`pip install upnpclient`）
5. **推荐使用**：
   - **最快速度**：使用 `get_pub_ip_fast()` ⭐（全球最快，推荐）
   - **标准使用**：使用 `get_pub_ip()`（功能全面）
   - **详细信息**：使用 `get_pub_ip_with_detail()`（需要地理位置等信息）
