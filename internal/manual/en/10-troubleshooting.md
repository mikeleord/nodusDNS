# Common problems

The most frequent difficulties and what to do, starting from the simplest check.

## A site or an app does not work
1. In the [Dashboard](/) pause the blocking for 5 minutes and try again. If nothing changes, the filters are not the problem.
2. If it works now, look up the domain in [Blocklist](/blocklist) with "Is this domain blocked?".
3. Add it to the exceptions in [Personal rules](/blocklist/rules). Apps often use several domains: look at "Blocked domains" in the Dashboard too, or turn on the [temporary log](/manual/resolution#temporary-log) for 5 minutes.

Browsers and phones remember the answers for a few minutes: close and reopen the app.

## I still see ads
- The browser uses its own DNS: turn off "secure DNS", or enter the DoH address of nodusDNS. Keep the anti-bypass protection on.
- The router announces a second DNS or an IPv6 DNS: remove them.
- The phone has a VPN or a different "Private DNS".
- The ads come from the same domain as the content, as on YouTube: no DNS filter can remove them.

## The browser complains about the certificate
- **Opening the panel**: the certificate is still the temporary one, or you are using the IP instead of the name. See [Certificates](/manual/settings#certificates).
- **Opening a blocked site**: it is the effect of the block page on HTTPS, and it cannot be avoided. Choose `0.0.0.0` in [Settings › General](/settings).

## The phone does not connect away from home
1. In [Settings › Security](/settings/security), "Encrypted DNS from the Internet" must be "only devices with an ID".
2. The phone must use its own address with the ID, not the one of the network.
3. DoT (Android) and DoH must be on in [Settings › Protocols](/settings/protocols), and ports 443 and 853 must reach nodusDNS from the router or the firewall.
4. For Android the certificate must be a wildcard one.

## A device away from home stops working
In [Settings › Security](/settings/security#abuse) look at "Blocked now". If its address is there press "Unblock", then raise the threshold or give it an [ID](/manual/devices#list-and-ids): a device with an ID has its own, higher thresholds.

If you use CrowdSec and the phone has an address that ended up in the list: with an ID it gets through only if "Also apply to clients using a device with an ID" is unticked in Automatic blocking. Otherwise change address (turn the 4G data off and on, or switch the modem off and on), or connect to the home VPN and press "Unblock" in the [CrowdSec](/settings/security#crowdsec) section. A CrowdSec ban lasts a few hours (4 by default).

## A DDNS name is not allowed in
- There is no address next to the name: the name is wrong, or the router does not update it.
- There is an address but it is not the one of your home: compare it with the one the router shows as Internet address. If they differ, the provider uses CGNAT and DDNS cannot work: use devices with an ID.

## All devices have the same address
There is a proxy in front of nodusDNS: type its address in [Settings › Protocols](/manual/settings#protocols). If instead the router acts as DNS for everyone, give the devices the address of nodusDNS.

## A forwarder does not turn on
nodusDNS tests it and leaves it off if it does not answer. With "no answer" your network may be blocking port 853: choose DoH. With a certificate error check the server name.

## The names of the home network do not work
Names such as `nas.lan` were known by the router. Add a [conditional forwarding](/manual/resolution#conditional-forwarding) to the router, or a [local zone](/manual/resolution#local-zones).

## Port 53 is in use
See who is using it, stop that program (for example dnsmasq, Pi-hole or AdGuard Home) and run the installation again:

```
sudo ss -lntup 'sport = :53'
```

## Some lists stay off
They exceed the domain limit or the free memory. Turn off the lists you do not need, or add RAM or [swap](/manual/getting-started#memory-and-swap).

## After a restart the DNS is slow
The Recursor waits for the network to be ready, up to one minute. If after 3 minutes it still does not resolve, nodusDNS restarts it by itself.

## I cannot log in
- Too many attempts: wait a few minutes, the block expires by itself.
- Lost password: use the [command from the server](/manual/terminal#forgotten-password).
- The 6-digit code is not accepted: check the time on the phone and on the server.
- Lost phone: use a recovery code, or the [command from the server](/manual/terminal#lost-phone).
- After restoring on another server a backup without "Accounts and certificates too", no 6-digit code is accepted: the credentials key is different. Remove the verification with the [command from the server](/manual/terminal#lost-phone) and turn it on again.
- nodusDNS does not start and the log says "credentials key": the file `/var/lib/nodusdns/keys/db.key` is damaged. Put it back from a backup with "Accounts and certificates too". If you do not have one, delete it: at the restart a new one is created, then enter the CrowdSec credentials again and remove and turn on again two-step verification.
- The panel does not open after changing the ports: wait 3 minutes, the previous ones come back.
