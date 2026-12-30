Output "./00-hero-overview.gif"
Require mote
Require python3
Set Shell "bash"
Set Theme "TokyoNight"
Set Width 920
Set Height 360
Set FontSize 18
Set Framerate 15
Set TypingSpeed 40ms
Set Padding 22
Set WindowBar Colorful

Hide
Type `eval "$(python3 demo_env.py init basic)"`
Enter
Sleep 1.2s
Type `PS1='\[\e[1;36m\]$ \[\e[0m\]' && clear`
Enter
Sleep 250ms
Show

Type `mote prod`
Enter
Sleep 800ms
Type `uname -sr`
Enter
Sleep 800ms
Type `exit`
Enter
Sleep 700ms

Type `mote cp ./app.tar prod:/tmp/mote-demo-app.tar`
Enter
Sleep 2.5s

Hide
Type `python3 demo_env.py verify basic`
Enter
Sleep 300ms
Show
