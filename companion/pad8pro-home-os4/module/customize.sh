#!/system/bin/sh
[ "$BOOTMODE" = true ] || abort "请在 Root 管理器 (KernelSU / APatch / Magisk) 内刷入，不支持 Recovery。"
[ "$ARCH" = arm64 ] || abort "仅支持 arm64 设备。"
[ -f /system_ext/bin/hyos_spawner ] || abort "未检测到 /system_ext/bin/hyos_spawner (需要澎湃 OS 4 纯原生桌面环境)。"
set_perm_recursive "$MODPATH" 0 0 0755 0644
ui_print "- 已安装小米平板澎湃 OS 4 桌面「修改默认屏幕」解锁模块"
ui_print "- 依赖 Zygisk Next (支持 Hyos API 1)"
ui_print "- 刷入后请重启平板（或重启桌面）生效：桌面双指捏合 -> 设置 -> 修改默认屏幕"
