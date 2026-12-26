# IRtool

[![Version](https://img.shields.io/badge/v2.0.3-blue.svg)](https://github.com/summerxzp/IRtool-next/releases)
[![License](https://img.shields.io/badge/MIT-green.svg)](LICENSE)
[![Windows](https://img.shields.io/badge/Windows%20x64-lightgrey.svg)]()

Windows 搴旀€ュ搷搴斿伐鍏凤紝闈㈠悜涓€绾垮畨鍏ㄤ汉鍛橈紝鎻愪緵涓绘満鍙栬瘉銆佸▉鑳佸彂鐜颁笌蹇€熷缃兘鍔涖€?
## 鍔熻兘

**鎸佷箙鍖栨娴?* 鈥?鎵弿鍚姩椤广€佽鍒掍换鍔°€佹湇鍔°€侀┍鍔ㄧ瓑鎸佷箙鍖栨潯鐩紝鑷姩绛惧悕楠岃瘉涓庨闄╄瘎绾?
**缃戠粶鐩戞帶** 鈥?瀹炴椂 TCP/UDP 杩炴帴鐩戞帶锛屽叧鑱旇繘绋嬭矾寰勪笌鍛戒护琛岋紝杩炴帴鍘嗗彶鍥炴函

**鏃ュ織閲囬泦** 鈥?Sysmon 浜嬩欢瀹炴椂璁㈤槄锛圖NS/缃戠粶/杩滅▼绾跨▼/鏂囦欢鍒涘缓绛夛級锛孌NS 鎶撳寘涓?TLS SNI 鎻愬彇

**鏁版嵁搴撴绱?* 鈥?鍏ㄩ噺浜嬩欢鏌ヨ锛屾寜鏉ユ簮/绫诲瀷/杩涚▼/鍩熷悕杩囨护锛孋SV 瀵煎嚭

**澶勭疆宸ヤ綔鍙?* 鈥?璺ㄦ暟鎹簮鎼滅储銆両OC 瑙勫垯鎵弿銆佸叧鑱斿彂鐜般€佷竴閿缃紙缁堟杩涚▼/鍒犻櫎鏉＄洰/璺宠浆娉ㄥ唽琛級

**澶栭儴宸ュ叿** 鈥?Bootstrap 妯″紡鑷姩涓嬭浇 Sysinternals 宸ュ叿锛孉uthenticode 绛惧悕楠岃瘉

## 涓嬭浇

[Releases](https://github.com/summerxzp/IRtool-next/releases) 椤甸潰涓嬭浇渚挎惡鐗堬紝瑙ｅ帇鍗崇敤銆?
> 闆跺閮ㄨ繍琛屾椂渚濊禆锛堢函鍘熺敓 Rust + egui锛屽唴缃?`wgpu 鈫?WARP 鈫?绾?CPU` 涓夌骇娓叉煋闄嶇骇锛屾敮鎸?Win10/11 / Windows Server / RDP / 鏃?GPU 铏氭嫙鏈猴級锛涘惎鍔ㄨ嚜鍔ㄨ姹?UAC 绠＄悊鍛樻彁鏉冿紝鎷掔粷浜﹀彲鏅€氭潈闄愰檷绾ц繍琛屻€?
## 寮€鍙?
```bash
cargo run -p irtool-egui
# 鍙戝竷渚挎惡鐗堬細
powershell -ExecutionPolicy Bypass -File scripts/build-portable.ps1
```

## 璁稿彲璇?
[MIT](LICENSE)
