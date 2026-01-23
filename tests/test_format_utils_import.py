"""
测试format_utils模块的导入功能
验证 from ppputils.format_utils import print 能够自动替换全局print
"""
import sys
import os
import builtins
from io import StringIO

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# 保存原始print
original_print = builtins.print

def test_import_and_auto_replace():
    """测试导入时自动替换全局print"""
    print("\n=== 测试导入format_utils模块 ===")
    
    # 重定向输出
    captured = StringIO()
    sys.stdout = captured
    
    # 导入format_utils模块（应该自动替换全局print）
    import format_utils
    
    # 使用全局print（应该已经被替换为带时间戳的版本）
    builtins.print("这是测试消息1")
    builtins.print("这是测试消息2")
    
    output = captured.getvalue()
    print(f"\n捕获的输出:\n{output}")
    
    # 验证输出包含时间戳
    import re
    timestamp_pattern = r'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]'
    matches = re.findall(timestamp_pattern, output)
    assert len(matches) >= 2, f"应该找到至少2个时间戳，但只找到{len(matches)}个"
    assert "这是测试消息1" in output, "应该包含测试消息1"
    assert "这是测试消息2" in output, "应该包含测试消息2"
    
    print("✓ 测试通过：导入format_utils后，全局print已被自动替换")

def test_from_import_print():
    """测试 from format_utils import print """
    print("\n=== 测试 from format_utils import print ===")
    
    # 恢复原始print（重新加载模块前）
    builtins.print = original_print
    
    # 重定向输出
    captured = StringIO()
    sys.stdout = captured
    
    # 重新导入format_utils（模拟新进程）
    # 注意：由于Python的模块缓存，我们需要重新加载
    if 'format_utils' in sys.modules:
        del sys.modules['format_utils']
    
    # 从format_utils导入print（这会触发模块加载，从而自动替换全局print）
    from format_utils import print as format_print
    
    # 使用导入的print函数
    format_print("使用导入的print函数")
    
    # 使用全局print（应该也被替换了，因为模块加载时已经替换）
    builtins.print("使用全局print")
    
    output = captured.getvalue()
    print(f"\n捕获的输出:\n{output}")
    
    # 验证输出包含时间戳
    import re
    timestamp_pattern = r'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]'
    matches = re.findall(timestamp_pattern, output)
    # 由于format_print和builtins.print都调用_print_with_timestamp，应该有2个时间戳
    assert len(matches) >= 2, f"应该找到至少2个时间戳，但只找到{len(matches)}个。输出: {output}"
    assert "使用导入的print函数" in output
    assert "使用全局print" in output
    
    print("✓ 测试通过：from format_utils import print 后，全局print也被替换")

if __name__ == '__main__':
    # 恢复原始print以便测试输出正常显示
    builtins.print = original_print
    
    try:
        test_import_and_auto_replace()
        test_from_import_print()
        print("\n" + "="*50)
        print("所有导入测试通过！")
        print("="*50)
    except Exception as e:
        print(f"\n测试失败: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
