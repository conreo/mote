Output "./01-qr-pairing.gif"
Require mote
Require python3
Set Shell "bash"
Set Theme "Dracula"
Set Width 1280
Set Height 960
Set FontSize 16
Set Framerate 15
Set TypingSpeed 35ms
Set Padding 22
Set WindowBar Colorful
Hide
Type "PS1='$ ' && clear"
Enter
Sleep 300ms
Show
Type "python3 loopback.py pair"
Enter
Sleep 6s
