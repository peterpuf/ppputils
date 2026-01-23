"""
测试ip_utils模块的所有功能
"""
import unittest
import time
import sys
import os

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ip_utils import (
    get_pub_ip_fast,
    get_pub_ip,
    get_pub_ip_with_detail,
    get_ip_by_dns,
    get_pub_ip_stun_method,
    get_pub_ip_upnp_method,
    get_public_ip_compare,
    _is_valid_ip,
    _is_private_ip
)


class TestIPUtils(unittest.TestCase):
    """测试IP工具函数"""

    def test_is_valid_ip(self):
        """测试IP地址验证"""
        self.assertTrue(_is_valid_ip("8.8.8.8"))
        self.assertTrue(_is_valid_ip("192.168.1.1"))
        self.assertTrue(_is_valid_ip("127.0.0.1"))
        self.assertFalse(_is_valid_ip("256.1.1.1"))
        self.assertFalse(_is_valid_ip("1.1.1"))
        self.assertFalse(_is_valid_ip("not an ip"))
        self.assertFalse(_is_valid_ip(""))

    def test_is_private_ip(self):
        """测试私有IP判断"""
        self.assertTrue(_is_private_ip("127.0.0.1"))
        self.assertTrue(_is_private_ip("10.0.0.1"))
        self.assertTrue(_is_private_ip("192.168.1.1"))
        self.assertTrue(_is_private_ip("172.16.0.1"))
        self.assertFalse(_is_private_ip("8.8.8.8"))
        self.assertFalse(_is_private_ip("1.1.1.1"))

    def test_get_pub_ip_fast(self):
        """测试最快获取公网IP（推荐方法）"""
        print("\n测试 get_pub_ip_fast (最快方法)...")
        start_time = time.time()
        ip = get_pub_ip_fast(timeout=0.5)
        elapsed = time.time() - start_time
        print(f"获取到IP: {ip}, 耗时: {elapsed:.3f}秒")
        
        if ip:
            self.assertTrue(_is_valid_ip(ip), f"IP格式无效: {ip}")
            self.assertFalse(_is_private_ip(ip), f"不应该返回私有IP: {ip}")
            self.assertNotEqual(ip, "127.0.0.1", "不应该返回127.0.0.1")
            if elapsed < 1.0:
                print(f"✓ 速度优秀 (<1.0秒)")
            elif elapsed < 2.0:
                print(f"✓ 速度良好 (<2.0秒)")
        else:
            print("警告: 未能获取到公网IP（可能是网络问题）")

    def test_get_pub_ip(self):
        """测试获取公网IP（基础方法）"""
        print("\n测试 get_pub_ip...")
        start_time = time.time()
        ip = get_pub_ip(timeout=3.0)
        elapsed = time.time() - start_time
        print(f"获取到IP: {ip}, 耗时: {elapsed:.2f}秒")
        
        if ip:
            self.assertTrue(_is_valid_ip(ip), f"IP格式无效: {ip}")
            self.assertFalse(_is_private_ip(ip), f"不应该返回私有IP: {ip}")
            self.assertNotEqual(ip, "127.0.0.1", "不应该返回127.0.0.1")
        else:
            print("警告: 未能获取到公网IP（可能是网络问题）")

    def test_get_pub_ip_with_detail(self):
        """测试获取公网IP（详细信息）"""
        print("\n测试 get_pub_ip_with_detail...")
        start_time = time.time()
        result = get_pub_ip_with_detail(timeout=3.0)
        elapsed = time.time() - start_time
        print(f"获取到结果: {result}, 耗时: {elapsed:.2f}秒")
        
        if result:
            self.assertIsInstance(result, dict, "应该返回字典")
            # 检查是否有IP字段
            ip_fields = ['ip', 'query', 'ipAddress', 'IPv4']
            has_ip = False
            ip_value = None
            for field in ip_fields:
                if field in result:
                    ip_value = str(result[field])
                    has_ip = True
                    break
            
            if has_ip:
                self.assertTrue(_is_valid_ip(ip_value), f"IP格式无效: {ip_value}")
                self.assertFalse(_is_private_ip(ip_value), f"不应该返回私有IP: {ip_value}")
                self.assertNotEqual(ip_value, "127.0.0.1", "不应该返回127.0.0.1")
            else:
                print("警告: 返回的字典中没有找到IP字段")
        else:
            print("警告: 未能获取到公网IP详情（可能是网络问题）")

    def test_get_ip_by_dns(self):
        """测试通过DNS获取IP"""
        print("\n测试 get_ip_by_dns...")
        start_time = time.time()
        ip = get_ip_by_dns()
        elapsed = time.time() - start_time
        print(f"获取到IP: {ip}, 耗时: {elapsed:.2f}秒")
        
        if ip:
            self.assertTrue(_is_valid_ip(ip), f"IP格式无效: {ip}")
            self.assertFalse(_is_private_ip(ip), f"不应该返回私有IP: {ip}")
            self.assertNotEqual(ip, "127.0.0.1", "不应该返回127.0.0.1")
        else:
            print("警告: 未能通过DNS获取到公网IP（可能需要安装dnspython或网络问题）")

    def test_get_pub_ip_stun_method(self):
        """测试通过STUN获取IP"""
        print("\n测试 get_pub_ip_stun_method...")
        start_time = time.time()
        ip = get_pub_ip_stun_method()
        elapsed = time.time() - start_time
        print(f"获取到IP: {ip}, 耗时: {elapsed:.2f}秒")
        
        if ip:
            self.assertTrue(_is_valid_ip(ip), f"IP格式无效: {ip}")
            self.assertFalse(_is_private_ip(ip), f"不应该返回私有IP: {ip}")
            self.assertNotEqual(ip, "127.0.0.1", "不应该返回127.0.0.1")
        else:
            print("警告: 未能通过STUN获取到公网IP（可能需要安装pystun或网络问题）")

    def test_get_pub_ip_upnp_method(self):
        """测试通过UPnP获取IP"""
        print("\n测试 get_pub_ip_upnp_method...")
        start_time = time.time()
        ip = get_pub_ip_upnp_method()
        elapsed = time.time() - start_time
        print(f"获取到IP: {ip}, 耗时: {elapsed:.2f}秒")
        
        if ip:
            self.assertTrue(_is_valid_ip(ip), f"IP格式无效: {ip}")
            self.assertFalse(_is_private_ip(ip), f"不应该返回私有IP: {ip}")
            self.assertNotEqual(ip, "127.0.0.1", "不应该返回127.0.0.1")
        else:
            print("警告: 未能通过UPnP获取到公网IP（可能需要安装upnpclient或路由器不支持）")

    def test_get_public_ip_compare(self):
        """测试综合方法获取IP"""
        print("\n测试 get_public_ip_compare...")
        start_time = time.time()
        results = get_public_ip_compare(timeout=2.0)
        elapsed = time.time() - start_time
        print(f"获取到结果: {results}, 总耗时: {elapsed:.2f}秒")
        
        self.assertIsInstance(results, dict, "应该返回字典")
        
        # 检查所有结果中的IP是否有效
        valid_results = 0
        for method_name, result in results.items():
            if 'ip' in result:
                ip = result['ip']
                self.assertTrue(_is_valid_ip(ip), f"方法 {method_name} 返回的IP格式无效: {ip}")
                self.assertFalse(_is_private_ip(ip), f"方法 {method_name} 不应该返回私有IP: {ip}")
                self.assertNotEqual(ip, "127.0.0.1", f"方法 {method_name} 不应该返回127.0.0.1")
                valid_results += 1
                print(f"  {method_name}: {ip} (响应时间: {result.get('response_time', 'N/A')}秒)")
            elif 'error' in result:
                print(f"  {method_name}: 错误 - {result['error']}")
        
        if valid_results == 0:
            print("警告: 所有方法都未能获取到有效的公网IP（可能是网络问题）")
        else:
            print(f"成功: {valid_results} 个方法成功获取到公网IP")


if __name__ == '__main__':
    unittest.main(verbosity=2)
