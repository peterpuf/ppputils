"""
综合测试文件 - 测试所有功能
"""
import sys
import os

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if __name__ == '__main__':
    print("="*60)
    print("运行所有测试...")
    print("="*60)
    
    # 运行IP工具测试
    print("\n1. 运行IP工具测试...")
    import unittest
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # 添加所有测试
    suite.addTests(loader.loadTestsFromName('test_ip_utils'))
    suite.addTests(loader.loadTestsFromName('test_format_utils'))
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # 运行导入测试
    print("\n2. 运行导入功能测试...")
    try:
        import test_format_utils_import
        print("导入测试已包含在format_utils测试中")
    except Exception as e:
        print(f"导入测试出错: {e}")
    
    print("\n" + "="*60)
    if result.wasSuccessful():
        print("✓ 所有测试通过！")
    else:
        print(f"✗ 有 {len(result.failures)} 个失败，{len(result.errors)} 个错误")
    print("="*60)
