<div align="center">

<img src="https://git.jgj52.dev/MCAuth/website/media/branch/main/public/assets/logo.png" width="400">

[![License: MIT](https://img.shields.io/badge/License-MIT-red.svg)](https://mit-license.org)
![Works On](https://img.shields.io/badge/works_on-my_machine-red)
![Time](https://hackatime.hackclub.com/api/v1/badge/U0922GMGGTU/MCAuth-net/api?color=red)

</div>

---

## Mirrors
[![Forgejo](https://img.shields.io/badge/Forgejo-git.jgj52.dev-f54927)](https://git.jgj52.dev/MCAuth/api)
[![GitHub](https://img.shields.io/badge/GitHub-github.com-181717)](https://github.com/MCAuth-net/api)

## What is MCAuth?
MCAuth is basically a project that helps developers authenticate their users' minecraft accounts, without hosting their own server for that.

## How does it work?
**Step 1:**\
You open the [website](https://mcauth.net), click **Get Started** and then **Log in with Minecraft**. You get a minecraft server ip.

**Step 2:**\
You join the server using your minecraft account (not cracked).\
For this, we run a "minecraft server", but it's more of a netty listener that behaves like a minecraft server, but with only the packets we need.
Source code [here](https://git.jgj52.dev/MCAuth/server).\
You should get the kick message **successfully connected** from the server.

That's it!

By default, you can only log in with minecraft
If you set your password, you can also log in with minecraft username & password.\
If you set your email, you can log in with email & password too!

## Self-Hosting
### docker
see [the compose repo](https://git.jgj52.dev/MCAuth/compose)
### i hate docker
before you start, you need two things: postgresql and redis

**API setup**
```shell
git clone https://git.jgj52.dev/MCAuth/api MCAuth-api
cd MCAuth-api
make build
mv .env.example .env
```
Now configure ``.env``.

Run it:
```shell
./build/api
```

**Server setup**
```shell
git clone https://git.jgj52.dev/MCAuth/server MCAuth-server
cd MCAuth-server
make build
mv .env.example .env
```
Configure ``.env``.

Run it:
```shell
./build/server
```

**Website setup**
```shell
git clone https://git.jgj52.dev/MCAuth/website MCAuth-website
cd MCAuth-website
npm ci
npm run build
```
Run it:
```shell
npm start
```
You can set port by setting the ``PORT`` environment variable.