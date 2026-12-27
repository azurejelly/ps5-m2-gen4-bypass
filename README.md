# ps5-m2-gen4-bypass

Allows you to bypass the M.2 Gen 4 drive requirement on jailbroken PS5 consoles **(firmware 13.40 ONLY)**.

>[!IMPORTANT]
>Currently, this payload only allows for the NVMe to be accessed on Linux. You cannot use it in Sony's game OS.

## AI disclosure

All of the payload code itself is AI generated. All I did was look up all the M.2 related functions that needed to be patched on IDA.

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

Once the exploit is done, simply send the payload from [releases](https://github.com/azurejelly/ps5-m2-gen4-bypass/releases/latest) to port 9021:

```shell
$ nc ps5-ip-here 9021 < gen4-bypasser.elf
```

If everything went well, the console should've booted normally.

## Notes

- You need a custom elfldr build because `SceRedisServer` (the process it normally attaches to) is not available when the console is in this state. The modified version attaches to `SceRemotePlay` instead. Whether that is a good or bad idea, I may never know.
- You will not be able to see any debug notifications while in the "incompatible M.2 drive" screen.

## Credits

- [Gl0ttis/ps5-ddd-bypass](https://github.com/Gl0ttis/ps5-ddd-bypass): AutoMounter documentation, dialog dismissal code, somewhat used as a template too