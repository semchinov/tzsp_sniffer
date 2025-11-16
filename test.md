
```bash
python3 main.py -h
```

```bash
sudo python3 main.py --list-interfaces
```

```bash
sudo tcpdump -i lo0 -n udp port 9999
```

```bash
sudo python3 main.py \
    -i en0 \
    --mode outgoing \
    --filter "tcp" \
    --dest 127.0.0.1:9999
```