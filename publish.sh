#!/bin/bash
# PyPI发布脚本

echo "============================================================"
echo "发布 ppputils 到 PyPI"
echo "============================================================"

# 检查分发包是否存在
if [ ! -d "dist" ] || [ -z "$(ls -A dist/*.whl dist/*.tar.gz 2>/dev/null)" ]; then
    echo "错误: 未找到分发包，请先运行: python3 -m build"
    exit 1
fi

echo "找到分发包:"
ls -lh dist/

echo ""
echo "请输入您的PyPI API Token (格式: pypi-xxxxx)"
echo "如果没有，请访问: https://pypi.org/manage/account/token/"
read -p "Token: " TOKEN

if [ -z "$TOKEN" ]; then
    echo "错误: Token不能为空"
    exit 1
fi

echo ""
echo "开始上传到PyPI..."
export TWINE_USERNAME=__token__
export TWINE_PASSWORD="$TOKEN"

twine upload dist/*

if [ $? -eq 0 ]; then
    echo ""
    echo "============================================================"
    echo "✓ 发布成功！"
    echo "============================================================"
    echo "等待1-2分钟后，可以安装："
    echo "  pip install --upgrade ppputils"
    echo ""
    echo "验证安装："
    echo "  python3 -c \"import ppputils; print(f'版本: {ppputils.__version__}')\""
    echo "============================================================"
else
    echo ""
    echo "============================================================"
    echo "✗ 发布失败，请检查错误信息"
    echo "============================================================"
fi
