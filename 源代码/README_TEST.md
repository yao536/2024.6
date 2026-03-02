# 测试说明

## 在 app.py 中测试钓鱼网站

### 快速测试步骤：

1. **启动本地HTTP服务器**（用于访问测试网站）：
   ```bash
   python -m http.server 8000
   ```

2. **启动 app.py**（在另一个终端）：
   ```bash
   python app.py
   ```

3. **在浏览器中打开 app.py**：
   - 访问：http://localhost:5000

4. **在 app.py 中输入测试URL**：
   ```
   http://localhost:8000/test_site.html
   ```

5. **点击"开始检测"查看结果**

### 测试URL示例：

**本地测试网站**：
- `http://localhost:8000/test_site.html`

**正常网站（对比测试）**：
- `https://www.google.com`
- `https://www.github.com`

