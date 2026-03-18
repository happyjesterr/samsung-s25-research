1. Spawn Android emulator. You can install the official APK of Smart Switch from online. Alternatively, the included file easy_mover_modded_nodebug.apk is the vulnerable version 3.7.68.6, slightly tweaked to shorten the wait between Wi-Fi Direct start and prompt to use LAN. With this version, it should take no more than 5 seconds.

2. Run nc 127.0.0.1 5554 to connect to Android emulator's admin console (or whatever that is). Follow their instructions to authenticate. Then, run:

redir add udp:8401:8400
redir add tcp:9401:9400

These will add redirections needed for the forwarder.

3. Modify spawn_sess.sh. Look for LAN_REMOTE and LAN_LOCAL, there should have the IPs of the S25 and your machine respectively. For EMU_HOST and EMU_WIFI, you can check using an adb shell into the emulator. We had this weird issue where the traffic will attempt to use eth0 and wlan0 at random, and disabling the interfaces seem to have issues too. If things do not work, you may have to switch EMU_WIFI between `eth0` and `wlan0`'s IP addresses in the emulator a few times

4. Generate a PIN on the receiver on the S25 (recommended). Alternatively, you can also use the QR code, but you'll need the deep link.

5. Run spawn_sess.sh with its sole argument being either the PIN or the deep link (remember quotes).

6. Either enter the PIN in the sender in the emulator or get the deep link or QR code there somehow. Wait for the LAN dialog to show up and click connect.

7. It should take a while for both ends to connect. Everything transferred between will end up in the dumps folder

Notes:

- spawn_sess_no_attach.sh does not attach you to the tmux session
- The TCP scripts support replaying traffic, but you'll have to figure out how, shouldn't be too hard, just look at the source

A lot of details are excluded here, feel free to explore or contact us at Bugscale.