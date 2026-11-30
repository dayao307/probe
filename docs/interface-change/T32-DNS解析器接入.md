# T32：DNS 解析器生命周期与接线

冻结的 \`dp/include/proto_parser.h\` 仅定义 \`parse/reset\`，没有实现方案 3.9 节要求的
\`probe/session_init/gap/session_free/buffers\` 或注册表。T32 在 \`dp/proto/dns/dns.h\`
以 \`dns_parser_entry\` 提供补充回调和模块内注册，不改变 T11/T12 ABI。

建议为后续协议解析器增加公共的版本化生命周期描述符和以应用 ID 索引的注册表；
定义统一检测缓冲区编号，暂用本模块内的 \`dns.query\`。检测回调仅同步借用字节；
若检测跨核，装配层必须把缓冲作为带所有权的快照经队列发送，不得保存借用指针。

TCP 重组的公开 \`deliver/gap\` 回调不携带 TSC，且可能在重组核运行。建议在 T23
的适配层将流片段/缺口与单调时间及流的在途引用一起交给解析阶段，保持每流有序。
T32 已接受显式 TSC，通过 \`dns_tcp_stream/dns_tcp_gap\` 接入，不接收逐包降级数据。
会话的所有者在清除/recycle flow 之前向解析所有者交付 close；后者调用
\`dns_flow_close\` 冲刷后归还引用。解析阶段只写 CL2，不得在会话阶段直接释放解析状态。

影响模块：T22 流关闭 / 回收，T23 TCP 重组，T30 应用识别和解析注册，T40 检测缓冲；
主链装配层将 DNS 话单编码为 T11/T12 \`DP_EVENT_XDR\` 后交给 T25/T28，不需改 schema。
