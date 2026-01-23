# 快速发布到PyPI

## 方式1：使用环境变量（推荐，最简单）

```bash
# 设置环境变量（替换为您的API Token）
export TWINE_USERNAME=__token__
export TWINE_PASSWORD=pypi-你的API-token

# 上传
twine upload dist/*
```

## 方式2：创建.pypirc配置文件

创建 `~/.pypirc` 文件：

```ini
[pypi]
username = __token__
password = pypi-你的API-token
```

然后上传：
```bash
twine upload dist/*
```

## 获取API Token

1. 登录PyPI：https://pypi.org/account/login/
2. 访问：https://pypi.org/manage/account/token/
3. 点击"Add API token"
4. 选择"Entire account"或"Project: ppputils"
5. 复制token（格式：`pypi-xxxxx`，只显示一次，请保存好）

## 一键发布脚本

创建并运行：

```bash
# 设置token（替换为您的实际token）
export TWINE_USERNAME=__token__
export TWINE_PASSWORD=pypi-你的API-token

# 上传
cd /Users/admin/PycharmProjects/ppputils
twine upload dist/*
```

## 验证发布

等待1-2分钟后：

```bash
pip install --upgrade ppputils
python3 -c "import ppputils; print(f'版本: {ppputils.__version__}')"
```
