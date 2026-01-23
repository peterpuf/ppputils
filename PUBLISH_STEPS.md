# PyPI发布步骤（包名已存在）

## 当前情况

- ✅ 包名 `ppputils` 已在PyPI上存在（您之前发布的）
- ✅ 当前版本：0.0.1（PyPI上）
- ✅ 新版本：0.0.2（准备发布）

## 发布步骤

### 1. 确认PyPI账号

确保您使用的是之前发布 `ppputils` 的PyPI账号：
- 作者：puff
- 邮箱：angrypuff333@gmail.com

### 2. 获取API Token

1. 登录PyPI：https://pypi.org/account/login/
2. 访问：https://pypi.org/manage/account/token/
3. 创建新的API Token（如果还没有）
4. 保存token（格式：`pypi-xxxxx`）

### 3. 配置认证

创建或编辑 `~/.pypirc` 文件：

```ini
[pypi]
username = __token__
password = pypi-你的API-token
```

### 4. 直接上传到PyPI（跳过TestPyPI）

由于包名已存在且是您自己的，可以直接上传：

```bash
# 上传新版本
twine upload dist/*
```

### 5. 验证发布

等待几分钟后：

```bash
# 安装最新版本
pip install --upgrade ppputils

# 验证版本
python3 -c "import ppputils; print(ppputils.__version__)"

# 测试功能
python3 -c "from ppputils import print; print('测试')"
```

## 版本更新说明

- **0.0.1** - 初始版本（已在PyPI）
- **0.0.2** - 当前版本（包含所有新功能）
  - ✅ 优化IP获取功能（全球最快）
  - ✅ 增强format_utils（支持set_args）
  - ✅ 添加文件名和行号
  - ✅ 完善测试和文档

## 注意事项

- ⚠️ 确保使用正确的PyPI账号（puff）
- ⚠️ 版本号不能回退，只能递增
- ⚠️ 上传后需要等待几分钟才能安装
