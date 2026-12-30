Output "./03-ai-grant-guardrail.gif"
Require mote
Require python3
Set Shell "bash"
Set Theme "TokyoNight"
Set Width 1020
Set Height 400
Set FontSize 16
Set Framerate 15
Set TypingSpeed 35ms
Set Padding 22
Set WindowBar Colorful

Hide
Type `eval "$(python3 demo_env.py init grant)"`
Enter
Sleep 1.8s
Type `PS1='\[\e[1;36m\]$ \[\e[0m\]' && clear`
Enter
Sleep 250ms
Show

Type `grant=$(mote grant --ca ca.key --ttl 300 --caps exec --cmd-prefix 'uname')`
Enter
Sleep 1.0s

Type `MOTE_GRANT="$grant" mote prod -- 'uname -sr'`
Enter
Sleep 1.2s

Type `MOTE_GRANT="$grant" mote prod -- 'id'`
Enter
Sleep 1.5s

Type `mote audit verify audit.jsonl --server-pub "$HOST_PUB"`
Enter
Sleep 2.8s

Hide
Type `python3 demo_env.py verify grant`
Enter
Sleep 300ms
Show
