"""Write a small synthetic capture for trying GraphTLS (no real traffic).

It writes dns.json, tls.json and http.json in the tshark -T json layout, a
labels.txt with the tcp.stream numbers of two made-up C2 servers, and an
intelligence cache (cache.json) so that Balance and Precision run offline.
All names, addresses and lookups are invented.

    python make_demo_capture.py
    python ../GraphTLS.py --tls tls.json --dns dns.json --http http.json \\
        --mode all --intel-cache cache.json --labels labels.txt --html viewer.html
"""
import json, random
random.seed(1)
def rnd(n): return ":".join("%02x"%random.randrange(256) for _ in range(n))
def zeros(n): return ":".join("00" for _ in range(n))
frame=[0]
def fr():
    frame[0]+=1; return str(frame[0])
dns=[];tls=[];http=[]
def dns_entry(client, name, ip, cname=None):
    ans={}
    if cname: ans[f"{name}: type CNAME"]={"dns.resp.name":name,"dns.cname":cname}
    ans[f"{cname or name}: type A"]={"dns.resp.name":cname or name,"dns.a":ip}
    dns.append({"_source":{"layers":{"frame":{"frame.number":fr()},"ip":{"ip.src":"10.0.0.53","ip.dst":client,"ip.ttl":"64"},
      "dns":{"Queries":{f"{name}: type A":{"dns.qry.name":name}},"Answers":ans}}}})
def ch(stream, client, server, sni, ciphers, groups, exts, sid, rand, ks, trel, tdelta, ttl):
    hs={"tls.handshake.type":"1","tls.handshake.version":"0x0303","tls.handshake.random":rand,
        "tls.handshake.session_id":sid,"tls.handshake.ciphersuites":{"tls.handshake.ciphersuite":ciphers}}
    for e in exts:
        d={"tls.handshake.extension.type":e}
        if e=="0": d["Server Name Indication extension"]={"tls.handshake.extensions_server_name":sni}
        if e=="10": d["tls.handshake.extensions_supported_groups"]={"tls.handshake.extensions_supported_group":groups}
        if e=="51": d["Key Share extension"]={"Key Share Entry: Group: x25519":{"tls.handshake.extensions_key_share_group":"29","tls.handshake.extensions_key_share_key_exchange":ks}}
        hs[f"Extension: {e}"]=d
    tls.append({"_source":{"layers":{"frame":{"frame.number":fr()},"ip":{"ip.src":client,"ip.dst":server,"ip.ttl":str(ttl)},
      "tcp":{"tcp.stream":str(stream),"Timestamps":{"tcp.time_relative":str(trel),"tcp.time_delta":str(tdelta)}},
      "tls":{"tls.record":{"tls.handshake":hs}}}}})
def sh(stream, client, server, cipher, sid, rand, ks, trel, tdelta, ttl):
    hs={"tls.handshake.type":"2","tls.handshake.version":"0x0303","tls.handshake.random":rand,"tls.handshake.session_id":sid,
        "tls.handshake.ciphersuite":cipher,"Extension: 43":{"tls.handshake.extension.type":"43","tls.handshake.extensions.supported_version":"0x0304"},
        "Extension: 51":{"tls.handshake.extension.type":"51","Key Share extension":{"Key Share Entry":{"tls.handshake.extensions_key_share_key_exchange":ks}}}}
    tls.append({"_source":{"layers":{"frame":{"frame.number":fr()},"ip":{"ip.src":server,"ip.dst":client,"ip.ttl":str(ttl)},
      "tcp":{"tcp.stream":str(stream),"Timestamps":{"tcp.time_relative":str(trel),"tcp.time_delta":str(tdelta)}},
      "tls":{"tls.record":{"tls.handshake":hs}}}}})

browser_c=["0x1301","0x1302","0x1303","0xc02b","0xc02f","0xc02c","0xc030"]
browser_e=["0","23","65281","10","11","35","16","5","13","18","51","45","43","27","17513"]
alt_c=["0x1301","0x1303","0x1302","0xc02c","0xc030"]
alt_e=["0","10","11","13","16","43","45","51"]
random.seed(7)
# benign sites, some behind a CDN alias with two addresses
sites=[]
for i in range(18):
    name="www.site%02d.com"%i
    if i%3==0:
        sites.append((name,"edge%02d.cdnfront.net"%i,["151.101.%d.%d"%(i,10),"151.101.%d.%d"%(i,11)]))
    else:
        sites.append((name,None,["93.184.%d.%d"%(i//4,20+i)]))
shared=("api.cloudsvc.com",None,["20.42.65.92"])
sites.append(shared)
stream=0; mal=[]
clients=["10.0.0.%d"%i for i in range(2,10)]
for client in clients:
    for name,cn,ips in random.sample(sites,7):
        ip=random.choice(ips)
        for a in ips: dns_entry(client,name,a,cname=cn)
        c,e=(browser_c,browser_e) if random.random()<0.7 else (alt_c,alt_e)
        ch(stream,client,ip,name,c,["29","23","24"],e,rnd(32),rnd(32),rnd(32),0.0012*random.uniform(0.8,1.2),0.0003,128)
        sh(stream,client,ip,"0x1301",rnd(32),rnd(32),rnd(32),0.03*random.uniform(0.8,1.2),0.02,54)
        stream+=1
# a few benign HTTP fetches
for i,(name,cn,ips) in enumerate(sites[:4]):
    http.append({"_source":{"layers":{"frame":{"frame.number":fr()},"ip":{"ip.src":clients[i],"ip.dst":ips[0]},
      "http":{"http.request.method":"GET","http.request.full_uri":"http://%s/index.html"%name}}}})
# C2 1: listed domain, odd handshake, beacons to two addresses
c2="cdn-upd4te-check.biz"; c2ips=["185.220.101.7","185.220.101.9"]
for a in c2ips: dns_entry("10.0.0.3",c2,a)
for k in range(6):
    a=c2ips[k%2]
    ch(stream,"10.0.0.3",a,c2,["0x002f","0x0035","0x000a"],["23"],["0","10","11","13"],zeros(32),rnd(32),rnd(16),5.0*(k+1),60.0,64)
    sh(stream,"10.0.0.3",a,"0x002f",zeros(32),rnd(32),"",5.1*(k+1),0.4,49)
    mal.append(stream); stream+=1
http.append({"_source":{"layers":{"frame":{"frame.number":fr()},"ip":{"ip.src":"10.0.0.3","ip.dst":c2ips[0]},
  "http":{"http.request.method":"POST","http.request.full_uri":"http://%s/gate.php"%c2ips[0]}}}})
http.append({"_source":{"layers":{"frame":{"frame.number":fr()},"ip":{"ip.src":c2ips[0],"ip.dst":"10.0.0.3"},
  "http":{"http.response.code":"200","http.content_type":"application/octet-stream","http.response_for.uri":"http://%s/gate.php"%c2ips[0]}}}})
# C2 2: unlisted, fronted through a CDN alias, Go-like handshake
c2b="telemetry-sync.xyz"; c2b_cn="sync01.fastedge.net"; c2bip="45.137.22.8"
dns_entry("10.0.0.6",c2b,c2bip,cname=c2b_cn)
for k in range(4):
    ch(stream,"10.0.0.6",c2bip,c2b,["0xc02f","0xc030","0xcca8"],["29","23"],["0","5","10","11","13","65281","16","43","51"],rnd(32),rnd(32),rnd(32),30.0*(k+1),30.0,64)
    sh(stream,"10.0.0.6",c2bip,"0xc02f",rnd(32),rnd(32),rnd(32),30.2*(k+1),0.25,51)
    mal.append(stream); stream+=1
json.dump(dns,open("dns.json","w"));json.dump(tls,open("tls.json","w"));json.dump(http,open("http.json","w"))
open("labels.txt","w").write("\n".join(map(str,mal))+"\n")
cache={"ioc":{c2:[True,"2024-11-02T00:00:00Z","malware"],c2ips[0]:[True,"2024-11-02T00:00:00Z","c2"]},
       "reputation":{c2:62.0,c2b:41.0,c2b_cn:35.0}}
json.dump(cache,open("cache.json","w"))
print(len(dns),len(tls),len(http),mal)
