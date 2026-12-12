# firewalld backend

Create an ipset that firewalld manages, then use a rich rule that matches it.

```bash
firewall-cmd --permanent --new-ipset=knock_ssh4 --type=hash:ip --option=family=inet
firewall-cmd --permanent --new-ipset=knock_ssh6 --type=hash:ip --option=family=inet6
firewall-cmd --permanent --add-rich-rule='rule source ipset=knock_ssh4 port port=22 protocol=tcp accept'
firewall-cmd --permanent --add-rich-rule='rule source ipset=knock_ssh6 port port=22 protocol=tcp accept'
firewall-cmd --reload
```

Configure the daemon with:

```toml
[firewall]
backend = "firewalld"
```

The daemon adds and removes entries; it expires them itself because firewalld
ipset entries do not carry per-entry timeouts the same way as nftables.
