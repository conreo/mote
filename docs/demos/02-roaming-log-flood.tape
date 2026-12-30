Output "./02-roaming-log-flood.gif"
Require mote
Require python3
Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set Width 1140
Set Height 740
Set FontSize 17
Set Framerate 15
Set TypingSpeed 32ms
Set Padding 24
Set WindowBar Colorful
Set Margin 12
Set MarginFill "#11111b"
Set BorderRadius 10

Hide
Type `eval "$(python3 demo_env.py init roam)"`
Enter
Sleep 500ms
Type `PS1='\[\e[1;36m\]❯ \[\e[0m\]' && clear`
Enter
Sleep 300ms
Show

Type `# Open a roaming UDP shell (keeps the same shell across network switches)`
Enter
Sleep 350ms
Type `mote -s build prod`
Sleep 200ms
Hide
Ctrl+U
Type `mote -s build --tcp-port $MOTE_TCP prod`
Enter
Sleep 900ms
Show

Type `echo "Before network switch: shell PID=$$" && echo $$ > pid_before`
Enter
Sleep 1.2s

Type `seq 1 2000   # 2,000-line build burst while UDP network path migrates...`
Enter
Sleep 2.4s

Type `echo "After network switch:  shell PID=$$" && echo $$ > pid_after`
Enter
Sleep 1.5s

Type `exit`
Enter
Sleep 1.0s

Type `# Steady-state bandwidth on a 2,000-line build burst:`
Enter
Sleep 300ms
Type `mote bench | sed -n '1,15p'`
Enter
Sleep 3.2s

Hide
Type `python3 demo_env.py verify roam`
Enter
Sleep 300ms
Show
