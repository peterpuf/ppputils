"""
测试新的format_utils功能
"""
import unittest
import sys
import os
import builtins
from io import StringIO

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestFormatUtilsNew(unittest.TestCase):
    """测试新的format_utils功能"""

    def setUp(self):
        """每个测试前保存原始print"""
        self.original_print = builtins.print
        self.captured_output = StringIO()

    def tearDown(self):
        """每个测试后恢复原始print"""
        builtins.print = self.original_print
        sys.stdout = sys.__stdout__

    def test_from_ppputils_import_print(self):
        """测试 from ppputils import print"""
        print("\n测试 from ppputils import print...")
        
        # 重定向输出
        sys.stdout = self.captured_output
        
        # 导入
        from ppputils import print as fmt_print
        
        # 使用
        fmt_print("测试消息")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        # 验证输出包含时间戳和文件名行号
        self.assertIn("测试消息", output)
        import re
        # 验证格式: [时间戳] [文件名:行号]
        pattern = r'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\] \[.*:\d+\]'
        self.assertTrue(re.search(pattern, output), "输出应该包含时间戳和文件名行号")

    def test_print_with_level(self):
        """测试 print_with_level"""
        print("\n测试 print_with_level...")
        
        sys.stdout = self.captured_output
        
        from ppputils.format_utils import print_with_level
        
        print_with_level("ERROR", "错误消息")
        print_with_level("INFO", "信息消息")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        self.assertIn("ERROR", output)
        self.assertIn("错误消息", output)
        self.assertIn("INFO", output)
        self.assertIn("信息消息", output)

    def test_print_with_tag(self):
        """测试 print_with_tag"""
        print("\n测试 print_with_tag...")
        
        sys.stdout = self.captured_output
        
        from ppputils.format_utils import print_with_tag
        
        print_with_tag("API", "API请求")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        self.assertIn("API", output)
        self.assertIn("API请求", output)

    def test_print_debug_error_warning(self):
        """测试 print_debug, print_error, print_warning"""
        print("\n测试 print_debug, print_error, print_warning...")
        
        sys.stdout = self.captured_output
        
        from ppputils import print_debug, print_error, print_warning
        
        print_debug("调试信息")
        print_error("错误信息")
        print_warning("警告信息")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        self.assertIn("DEBUG", output)
        self.assertIn("调试信息", output)
        self.assertIn("ERROR", output)
        self.assertIn("错误信息", output)
        self.assertIn("WARNING", output)
        self.assertIn("警告信息", output)

    def test_print_with_filename_lineno(self):
        """测试print包含文件名和行号"""
        print("\n测试print包含文件名和行号...")
        
        sys.stdout = self.captured_output
        
        from ppputils import print as fmt_print
        
        # 在不同位置调用
        fmt_print("消息1")
        fmt_print("消息2")
        
        output = self.captured_output.getvalue()
        print(f"捕获的输出: {output}")
        
        # 验证包含文件名和行号
        import re
        pattern = r'\[.*:\d+\]'
        matches = re.findall(pattern, output)
        self.assertGreaterEqual(len(matches), 2, "应该找到至少2个文件名:行号")


if __name__ == '__main__':
    unittest.main(verbosity=2)
