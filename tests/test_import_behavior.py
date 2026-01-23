"""
测试导入format_utils后，其他文件是否自动生效
"""
import sys
import os
import builtins
from io import StringIO

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# 保存原始print
original_print = builtins.print

def test_cross_module_print():
    """测试跨模块的print自动替换"""
    print("\n" + "="*60)
    print("测试：在一个文件中导入format_utils后，其他文件是否自动生效")
    print("="*60)
    
    # 重定向输出
    captured = StringIO()
    sys.stdout = captured
    
    # 模拟场景：在main.py中导入format_utils
    print("\n[步骤1] 在main.py中导入format_utils...")
    from format_utils import print as fmt_print
    
    # 在main.py中使用print
    print("[main.py] 这是main.py中的print")
    builtins.print("[main.py] 这是main.py中的builtins.print")
    
    # 模拟场景：导入其他模块（其他模块没有导入format_utils）
    print("\n[步骤2] 模拟导入其他模块（module_a.py）...")
    
    # 创建一个模拟的其他模块
    class MockModule:
        def some_function(self):
            # 这个函数内部使用print，但没有导入format_utils
            print("[module_a.py] 这是module_a.py中的print（未导入format_utils）")
            builtins.print("[module_a.py] 这是module_a.py中的builtins.print")
    
    module_a = MockModule()
    module_a.some_function()
    
    # 获取输出
    output = captured.getvalue()
    sys.stdout = sys.__stdout__
    
    print("\n" + "="*60)
    print("输出结果：")
    print("="*60)
    print(output)
    
    # 验证所有print都带时间戳
    import re
    timestamp_pattern = r'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]'
    matches = re.findall(timestamp_pattern, output)
    
    print("\n" + "="*60)
    print("验证结果：")
    print("="*60)
    print(f"找到 {len(matches)} 个时间戳")
    
    # 应该至少有4个时间戳（main.py的2个 + module_a.py的2个）
    if len(matches) >= 4:
        print("✓ 成功！所有print都自动带时间戳，包括其他模块中的print")
        print("\n结论：只要在一个文件中导入format_utils，全局print就会被替换，")
        print("      其他文件无需再次导入即可使用带时间戳的print！")
    else:
        print(f"✗ 失败！只找到 {len(matches)} 个时间戳，应该有至少4个")
    
    print("="*60)

if __name__ == '__main__':
    # 恢复原始print以便测试输出正常显示
    builtins.print = original_print
    
    try:
        test_cross_module_print()
    except Exception as e:
        print(f"\n测试失败: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
