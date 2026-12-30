Output "./03-ai-grant-guardrail.gif"
Require mote
Require python3
Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set Width 1140
Set Height 720
Set FontSize 17
Set Framerate 15
Set TypingSpeed 32ms
Set Padding 24
Set WindowBar Colorful
Set Margin 12
Set MarginFill "#11111b"
Set BorderRadius 10

Hide
Type `eval "$(python3 demo_env.py init grant)"`
Enter
Sleep 2.0s
Type `PS1='\[\e[1;36m\]❯ \[\e[0m\]' && clear`
Enter
Sleep 400ms
Show

Type `# 1. Issue a 5-minute ephemeral grant scoped ONLY to 'uname' (no raw SSH keys)`
Enter
Sleep 350ms
Type `grant=$(mote grant --ca-key ca.key --ttl 300 --caps exec --cmd-prefix 'uname')`
Enter
Sleep 1.2s
Type `MOTE_GRANT="$grant" mote grant inspect`
Enter
Sleep 2.0s

Type `# 2. Allowed command runs cleanly:`
Enter
Sleep 300ms
Type `MOTE_GRANT="$grant" mote prod -- 'uname -sr'`
Enter
Sleep 1.4s

Type `# 3. Disallowed command is blocked & recorded in the signed audit log:`
Enter
Sleep 300ms
Type `MOTE_GRANT="$grant" mote prod -- 'id'`
Enter
Sleep 1.8s

Type `# 4. Verify the Ed25519 hash-chained daemon audit log:`
Enter
Sleep 300ms
Type `mote audit verify audit.jsonl --server-pub "$HOST_PUB"`
Enter
Sleep 3.2s

Hide
Type `python3 demo_env.py verify grant`
Enter
Sleep 400ms
Show
