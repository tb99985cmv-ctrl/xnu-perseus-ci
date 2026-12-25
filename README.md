# xnu-perseus-ci

CI 服务：在云端对小米 MIX3 (perseus) 的 UniXNU/XNU 内核二进制做分析与补丁重打包。

- recon.py：下载母本与 276 底座，反汇编 _vm_page_init/_pmap_startup，扫描 brk 与可用代码洞
- 产出直接提交回仓库（recon.txt / disasm.txt），经 CDN 取回

trigger: 2026-12-26 recon-v4
