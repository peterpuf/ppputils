# 发布到PyPI指南

## 准备工作

### 1. 安装必要的工具

```bash
pip install build twine
```

### 2. 检查setup.py配置

确保以下信息正确：
- `name`: 包名（ppputils）
- `version`: 版本号（0.0.1）
- `author`: 作者名
- `author_email`: 作者邮箱（需要填写）
- `url`: 项目地址
- `description`: 简短描述
- `long_description`: 详细描述（从README.md读取）

### 3. 更新版本号

每次发布新版本时，需要更新 `setup.py` 中的 `version` 字段。

## 发布步骤

### 步骤1: 清理旧的构建文件

```bash
rm -rf build/ dist/ *.egg-info
```

### 步骤2: 构建分发包

```bash
python3 -m build
```

这会创建：
- `dist/ppputils-0.0.1.tar.gz` (源码包)
- `dist/ppputils-0.0.1-py3-none-any.whl` (wheel包)

### 步骤3: 检查分发包

```bash
# 检查分发包内容
twine check dist/*
```

### 步骤4: 测试上传到TestPyPI（可选但推荐）

```bash
# 先上传到TestPyPI测试
twine upload --repository testpypi dist/*

# 测试安装
pip install --index-url https://test.pypi.org/simple/ ppputils
```

### 步骤5: 上传到PyPI

```bash
# 上传到正式PyPI
twine upload dist/*
```

## PyPI账号设置

### 创建PyPI账号

1. 访问 https://pypi.org/account/register/
2. 注册账号并验证邮箱

### 创建API Token（推荐）

1. 登录PyPI后，访问 https://pypi.org/manage/account/token/
2. 创建新的API Token
3. 保存token（只显示一次）

### 配置认证

#### 方法1: 使用API Token（推荐）

创建 `~/.pypirc` 文件：

```ini
[pypi]
username = __token__
password = pypi-你的API-token
```

#### 方法2: 命令行输入

直接运行 `twine upload`，会提示输入用户名和密码。

## 发布后验证

```bash
# 等待几分钟后，测试安装
pip install ppputils

# 测试导入
python3 -c "from ppputils import print; print('测试')"
```

## 更新版本

1. 修改 `setup.py` 中的 `version`
2. 提交并推送代码
3. 重新构建和上传

```bash
# 更新版本号后
python3 -m build
twine upload dist/*
```

## 注意事项

- ⚠️ 版本号一旦发布不能重复使用
- ⚠️ 确保所有测试通过
- ⚠️ 确保README.md格式正确
- ⚠️ 建议先在TestPyPI测试
