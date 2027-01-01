# ps5-m2-gen4-bypass

Allows you to bypass the M.2 Gen 4 drive requirement on jailbroken PS5 consoles.

>[!IMPORTANT]
>Currently, this payload only allows the NVMe drive to be accessed from Linux. Support for the stock PS5 OS [is an early work in progress](https://twitter.com/possiblyazure/status/2137356396438159646) and not yet in this repo.

## Firmware 4.00 - 4.53

It is worth noting that firmwares between 4.00 and 4.53 have a "bug" (more of an oversight) that allow you to use Gen 2 or 3 M.2 drives without jailbreaking. It consists on writing the first few MBs of an already formatted Gen 4 drive to an incompatible one. See [Bringus Studios' video](https://www.youtube.com/watch?v=Uds315QBUnE) or [this wiki](https://wiki.ps5-linux.eu/getting-started/drives/#gen3-nvme-unlock) for more information on how to do this.

This works because on those firmwares the console only checks the device's capabilities when a reformat is requested from System Settings *or* when the drive is unformatted. Writing the first few MBs makes the console think the drive is already formatted, thus skipping the M.2 capability check entirely. This bug was patched on firmware 5.00.

## AI disclosure

As I have no prior experience on patching stuff like this, most of the payload code is AI generated. All I did was look up all the M.2 related functions that needed to be patched on IDA and told a LLM to do it for me.

## Usage

Since we need a jailbreak as soon as the system starts, clone [ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point):

```shell
$ git clone https://github.com/Gl0ttis/ps5-blu-point
$ cd ps5-blu-point/
```

Replace the original `wobkot-elfldr.elf` with the one from the [`resources/` folder](./resources/wobkot-elfldr.elf), then run the exploit as described in [the project's README](https://github.com/Gl0ttis/ps5-blu-point/blob/main/README.md):

```shell
$ python3 exploit.py --iface eth0 --target-ip ps5-ip-here --firmware 13.40 --payload relapse
```

Once the exploit is done, simply send the payload from [releases](https://github.com/azurejelly/ps5-m2-gen4-bypass/releases) to port 9021:

```shell
$ nc ps5-ip-here 9021 < gen4-bypasser.elf
```

If everything went well, the console should've booted normally.

## Notes

- You need a custom elfldr build because `SceRedisServer` (the process it normally attaches to) is not available when the console is in this state. The modified version attaches to `SceRemotePlay` instead. Whether that is a good or bad idea, I may never know.
- You will not be able to see any debug notifications while in the "incompatible M.2 drive" screen.

## Credits

- [Gl0ttis](https://github.com/Gl0ttis): AutoMounter documentation, dialog dismissal code and adding support for most firmwares
- [Dr.Yenyen](https://github.com/DrYenyen): help with porting the payload to other firmwares, testing
