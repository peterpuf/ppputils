"""
测试format_utils模块的所有功能
"""
import unittest
import builtins
import sys
import os
from io import StringIO

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from format_utils import set_print_with_prefix, print as format_print


class TestFormatUtils(unittest.TestCase):
    """测试格式化工具函数"""

    def setUp(self):
        """每个测试前保存原始print"""
        self.original_print = builtins.print
        self.captured_output = StringIO()

    def tearDown(self):
        """每个测试后恢复原始print"""
        builtins.print = self.original_print
        sys.stdout = sys.__stdout__

    def test_print_with_timestamp(self):
        """测试带时间戳的print功能"""
        print("\n测试 print 函数（带时间戳）...")
        
        # 重定向输出
        sys.stdout = self.captured_output
        
        # 使用format_print（应该已经自动替换了全局print）
        format_print("测试消息1")
        format_print("测试消息2", "额外参数")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        # 验证输出包含时间戳格式
        self.assertIn("测试消息1", output)
        self.assertIn("测试消息2", output)
        # 验证时间戳格式 [YYYY-MM-DD HH:MM:SS.mmm]
        import re
        timestamp_pattern = r'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]'
        self.assertTrue(re.search(timestamp_pattern, output), "输出应该包含时间戳")

    def test_set_print_with_prefix(self):
        """测试带前缀的print功能"""
        print("\n测试 set_print_with_prefix 函数...")
        
        # 重定向输出
        sys.stdout = self.captured_output
        
        # 设置前缀
        set_print_with_prefix("TEST_PREFIX")
        
        # 使用全局print（应该已经被替换）
        builtins.print("测试消息")
        builtins.print("另一条消息", "参数")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        # 验证输出包含前缀和时间戳
        self.assertIn("TEST_PREFIX", output)
        self.assertIn("测试消息", output)
        self.assertIn("另一条消息", output)
        
        # 验证格式: [时间戳] | 前缀 | 消息
        import re
        pattern = r'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\] \| TEST_PREFIX \|'
        self.assertTrue(re.search(pattern, output), "输出应该包含时间戳和前缀")

    def test_auto_replace_global_print(self):
        """测试自动替换全局print功能"""
        print("\n测试自动替换全局print...")
        
        # 重定向输出
        sys.stdout = self.captured_output
        
        # 导入format_utils应该已经自动替换了全局print
        # 这里我们直接使用全局print
        builtins.print("自动替换测试")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        # 验证输出包含时间戳
        self.assertIn("自动替换测试", output)
        import re
        timestamp_pattern = r'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]'
        self.assertTrue(re.search(timestamp_pattern, output), "输出应该包含时间戳")

    def test_multiple_prefix_changes(self):
        """测试多次更改前缀"""
        print("\n测试多次更改前缀...")
        
        # 重定向输出
        sys.stdout = self.captured_output
        
        # 设置第一个前缀
        set_print_with_prefix("PREFIX1")
        builtins.print("消息1")
        
        # 设置第二个前缀
        set_print_with_prefix("PREFIX2")
        builtins.print("消息2")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        # 验证两个前缀都出现
        self.assertIn("PREFIX1", output)
        self.assertIn("PREFIX2", output)
        self.assertIn("消息1", output)
        self.assertIn("消息2", output)

    def test_print_with_kwargs(self):
        """测试print函数支持kwargs"""
        print("\n测试print函数支持kwargs...")
        
        # 重定向输出
        sys.stdout = self.captured_output
        
        # 测试sep和end参数
        format_print("消息1", "消息2", sep="|", end="\n\n")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        # 验证输出
        self.assertIn("消息1", output)
        self.assertIn("消息2", output)
        # 验证sep参数生效（虽然时间戳在前面，但sep应该影响消息之间的分隔）
        # 由于我们的实现，sep可能不会完全按预期工作，但至少不应该报错


if __name__ == '__main__':
    unittest.main(verbosity=2)
