import requests
import concurrent.futures
import socket
import json
import time
import re
from typing import Optional, List, Dict, Any


def get_pub_ip_fast(timeout: float = 0.5) -> Optional[str]:
    """
    全球最快获取公网IP（推荐）
    使用最快的全球CDN服务，优先返回第一个结果
    适合全球任何地方使用，速度最快
    """
    # 最快的全球CDN服务（Anycast，全球覆盖），按速度排序
    fast_services = [
        "https://1.1.1.1/cdn-cgi/trace",  # Cloudflare (全球最快，Anycast)
        "https://api.ipify.org?format=text",  # ipify (全球CDN)
        "https://icanhazip.com",  # icanhazip (全球CDN)
        "https://checkip.amazonaws.com",  # AWS (全球CDN)
        "https://api.ip.sb/ip",  # ip.sb (全球CDN)
        "https://ifconfig.me/ip",  # ifconfig.me (全球CDN)
        "https://ident.me/",  # ident.me (全球CDN)
        "https://ipecho.net/plain",  # ipecho (全球CDN)
    ]

    def fetch_ip(url: str) -> Optional[str]:
        try:
            # 使用合理的超时，确保能获取到结果
            resp = requests.get(url, timeout=min(timeout, 1.0), stream=False)
            text = resp.text.strip()

            ip = None
            # 特殊解析
            if "ip=" in text:  # Cloudflare trace
                for line in text.splitlines():
                    if line.startswith("ip="):
                        ip = line.split("=", 1)[1].strip()
                        break
            else:
                ip = text if _is_valid_ip(text) else None
            
            # 过滤掉无效IP（私有IP、localhost等）
            if ip and _is_valid_ip(ip) and not _is_private_ip(ip):
                return ip
            return None
        except:
            return None

    # 使用激进的并发策略：快速返回第一个结果
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(fast_services)) as executor:
        futures = {executor.submit(fetch_ip, url): url for url in fast_services}
        try:
            # 使用合理的超时，确保能获取到结果
            for future in concurrent.futures.as_completed(futures, timeout=min(timeout * 2, 2.0)):
                ip = future.result()
                if ip:
                    # 立即取消其他请求
                    for f in futures:
                        f.cancel()
                    return ip
        except concurrent.futures.TimeoutError:
            pass
    
    return None


def get_pub_ip(timeout: float = 0.5) -> Optional[str]:
    """
    全球最快获取公网IP
    使用全球CDN服务，优先选择最快的服务，适合全球任何地方使用
    """
    # 优化后的服务列表：全球CDN优先，按速度排序
    services = [
        # 全球CDN服务（Anycast，全球最快）
        "https://1.1.1.1/cdn-cgi/trace",  # Cloudflare (全球最快，Anycast)
        "https://checkip.amazonaws.com",  # AWS (全球CDN)
        "https://api.ipify.org?format=text",  # ipify (全球CDN)
        "https://icanhazip.com",  # icanhazip (全球CDN)
        "https://ifconfig.me/ip",  # ifconfig.me (全球CDN)
        "https://api.ip.sb/ip",  # ip.sb (全球CDN，支持IPv4/IPv6)
        "https://whatismyip.akamai.com/",  # Akamai (全球CDN)
        "https://myip.dnsomatic.com/",  # DNS-O-Matic (全球CDN)
        "https://ident.me/",  # ident.me (全球CDN)
        "https://ipecho.net/plain",  # ipecho (全球CDN)
        
        # 备用服务（国内优化）
        "http://ip.360.cn/IPShare/info",  # 360 (国内)
        "http://ip.cn/api/index?ip=&type=0",  # ip.cn (国内)
    ]

    def fetch_ip(url: str) -> Optional[str]:
        try:
            # 使用更短的超时，快速失败
            resp = requests.get(url, timeout=min(timeout, 0.8), stream=False)
            text = resp.text.strip()

            ip = None
            # 特殊解析
            if "cip" in text and "cname" in text:  # sohu
                m = re.search(r'"cip":\s*"([0-9.]+)"', text)
                ip = m.group(1) if m else None
            elif text.startswith("{") and "360" in url:  # 360
                ip = resp.json().get("ip")
            elif "ip.cn" in url and text.startswith("{"):  # ip.cn
                ip = resp.json().get("ip")
            elif "ip=" in text:  # Cloudflare trace
                for line in text.splitlines():
                    if line.startswith("ip="):
                        ip = line.split("=", 1)[1].strip()
                        break
            else:
                ip = text if _is_valid_ip(text) else None
            
            # 过滤掉无效IP（私有IP、localhost等）
            if ip and _is_valid_ip(ip) and not _is_private_ip(ip):
                return ip
            return None
        except:
            return None

    # 优化并发策略：使用更短的超时，快速返回第一个结果
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(services)) as executor:
        futures = {executor.submit(fetch_ip, url): url for url in services}
        try:
            # 使用更激进的超时策略，快速返回第一个结果
            for future in concurrent.futures.as_completed(futures, timeout=min(timeout * 2, 2.0)):
                ip = future.result()
                if ip:
                    # 取消其他未完成的请求
                    for f in futures:
                        f.cancel()
                    return ip
        except concurrent.futures.TimeoutError:
            pass
    
    return None


def get_pub_ip_with_detail(timeout: float = 0.5) -> Optional[Dict[str, Any]]:
    """
    使用返回JSON数据的服务，获取更详细信息
    优化：优先使用全球CDN服务，快速获取
    """
    # 优化后的服务列表：全球CDN优先，按速度和可靠性排序
    json_services = [
        "https://ipinfo.io/json",  # 全球CDN，速度快
        "https://api.ipify.org?format=json",  # 全球CDN
        "https://api.ip.sb/geoip",  # ip.sb，全球CDN
        "https://ipapi.co/json",  # 全球CDN
        "https://api.bigdatacloud.net/data/client-ip",  # 全球CDN
        "https://ip-api.com/json",  # 全球CDN
        "https://geolocation-db.com/json/",  # 全球CDN
        "https://api.techniknews.net/ipgeo/",  # 备用
        "https://api.ipgeolocation.io/ipgeo?apiKey=free",  # 备用
        "https://freegeoip.app/json/",  # 备用（可能已废弃）
    ]

    def fetch_json_data(url: str) -> Optional[Dict]:
        try:
            # 使用更短的超时，快速失败
            response = requests.get(url, timeout=min(timeout, 0.8), stream=False)
            data = response.json()

            # 标准化不同服务的字段名
            ip_fields = ['ip', 'query', 'ipAddress', 'IPv4']
            for field in ip_fields:
                if field in data:
                    ip_str = str(data[field])
                    # 验证IP格式并过滤掉私有IP
                    if _is_valid_ip(ip_str) and not _is_private_ip(ip_str):
                        return data
            return None
        except Exception:
            return None

    # 优化并发策略：快速返回第一个结果
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(json_services)) as executor:
        future_to_url = {executor.submit(fetch_json_data, url): url for url in json_services}
        try:
            # 使用更激进的超时策略
            for future in concurrent.futures.as_completed(future_to_url, timeout=min(timeout * 2, 2.0)):
                result = future.result()
                if result:
                    # 取消其他未完成的请求
                    for f in future_to_url:
                        f.cancel()
                    return result
        except concurrent.futures.TimeoutError:
            pass

    return None


def get_ip_by_dns() -> Optional[str]:
    """通过DNS查询获取公网IP"""
    try:
        # 方法1: 查询OpenDNS
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ['208.67.222.222', '208.67.220.220']  # OpenDNS

        result = resolver.resolve('myip.opendns.com', 'A')
        ip = str(result[0])
        # 过滤掉私有IP
        if ip and _is_valid_ip(ip) and not _is_private_ip(ip):
            return ip
        return None
    except ImportError:
        # 如果没有安装dnspython，使用socket方法
        pass
    except Exception:
        pass

    try:
        # 方法2: 通过UDP连接获取本地对外IP
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]

            # 检查是否为公网IP
            if not _is_private_ip(local_ip):
                return local_ip
    except Exception:
        pass

    return None


def get_pub_ip_stun_method() -> Optional[str]:
    """使用STUN协议获取公网IP"""
    try:
        import stun
        nat_type, external_ip, external_port = stun.get_ip_info()
        # 过滤掉私有IP
        if external_ip and _is_valid_ip(external_ip) and not _is_private_ip(external_ip):
            return external_ip
        return None
    except ImportError:
        print("需要安装pystun: pip install pystun")
    except Exception:
        pass

    return None


def get_pub_ip_upnp_method() -> Optional[str]:
    """通过UPnP获取外网IP (需要路由器支持)"""
    try:
        import upnpclient
        devices = upnpclient.discover()

        for device in devices:
            if 'WANIPConnection' in str(device.services):
                wan_service = device['WANIPConnection']
                ip = wan_service.GetExternalIPAddress()['NewExternalIPAddress']
                # 过滤掉私有IP
                if ip and _is_valid_ip(ip) and not _is_private_ip(ip):
                    return ip
        return None
    except ImportError:
        print("需要安装upnpclient: pip install upnpclient")
    except Exception:
        pass

    return None


def _is_valid_ip(ip: str) -> bool:
    """验证IP地址格式"""
    try:
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        for part in parts:
            if not (0 <= int(part) <= 255):
                return False
        return True
    except:
        return False


def _is_private_ip(ip: str) -> bool:
    """检查是否为私有IP"""
    try:
        parts = [int(x) for x in ip.split('.')]
        # 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
        return (parts[0] == 10 or
                (parts[0] == 172 and 16 <= parts[1] <= 31) or
                (parts[0] == 192 and parts[1] == 168) or
                parts[0] == 127)  # localhost
    except:
        return False


def get_public_ip_compare(timeout: float = 0.5) -> Dict[str, Any]:
    """综合多种方法获取公网IP"""
    methods = {
        'get_pub_ip_fast': lambda: get_pub_ip_fast(timeout),  # 最快方法
        'get_pub_ip': lambda: get_pub_ip(timeout),
        'get_pub_ip_detail': lambda: get_pub_ip_with_detail(timeout),
        'get_ip_by_dns': get_ip_by_dns,
        'get_pub_ip_stun_method': get_pub_ip_stun_method,
        'get_pub_ip_upnp_method': get_pub_ip_upnp_method,
    }

    results = {}

    for method_name, method_func in methods.items():
        try:
            start_time = time.time()
            result = method_func()
            end_time = time.time()

            if result:
                if isinstance(result, dict):
                    # JSON服务返回详细信息
                    ip_fields = ['ip', 'query', 'ipAddress', 'IPv4']
                    for field in ip_fields:
                        if field in result:
                            ip = str(result[field])
                            # 过滤掉私有IP
                            if _is_valid_ip(ip) and not _is_private_ip(ip):
                                results[method_name] = {
                                    'ip': ip,
                                    'details': result,
                                    'response_time': round(end_time - start_time, 3)
                                }
                                break
                else:
                    # 纯文本IP
                    ip = str(result)
                    # 过滤掉私有IP
                    if _is_valid_ip(ip) and not _is_private_ip(ip):
                        results[method_name] = {
                            'ip': ip,
                            'response_time': round(end_time - start_time, 3)
                        }
        except Exception as e:
            results[method_name] = {'error': str(e)}

    return results