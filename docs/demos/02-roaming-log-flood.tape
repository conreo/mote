Output "./02-roaming-log-flood.gif"
Require mote
Require python3
Set Shell "bash"
Set Theme "Dracula"
Set Width 1280
Set Height 780
Set FontSize 20
Set Framerate 15
Set TypingSpeed 35ms
Set Padding 22
Set WindowBar Colorful
Hide
Type "PS1='$ ' && clear"
Enter
Sleep 300ms
Show
Type "python3 loopback.py roam"
Enter
Sleep 1.5s
Type "echo $$ | tee before"
Enter
Sleep 600ms
Type "seq 1 2000 && touch rebind"
Enter
Sleep 1.5s
Type "echo $$ | tee after"
Enter
Sleep 800ms
Type "exit"
Enter
Sleep 1s
Type "mote bench | sed -n '1,15p'"
Enter
Sleep 3s
