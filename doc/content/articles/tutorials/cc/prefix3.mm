# name the prefix of one command, whatever prefix is set
cc exec prefix=foo ls /
cc exec-once prefix=foo echo "foo"

# together with a filter for that command
cc with-filter name=server background prefix=bar /usr/bin/program

# the prefix names the commands, as before
cc responses foo
cc delete command foo
