# 聊天渲染依赖

以下文件来自 npm 正式发布包，由 Go 程序嵌入并本地提供；运行时无需 npm、构建前端或访问 CDN。

| npm 包 | 版本 | 许可证 | 发布包文件 → 本地文件 |
| --- | --- | --- | --- |
| `markdown-it` | `15.0.3` | MIT | `dist/browser/markdown-it.umd.min.js` → `markdown-it.min.js` |
| `@highlightjs/cdn-assets` | `11.12.0` | BSD-3-Clause | `highlight.min.js`；`styles/github-dark.min.css` → `highlight.css` |

升级时核对 npm 元数据的 `dist.integrity`，并用同一发布包内的 `LICENSE` 更新对应的许可证文件。
