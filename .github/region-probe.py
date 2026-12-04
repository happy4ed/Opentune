import base64,json,re,sys,time,urllib.parse,urllib.request
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
def varint(n):
    out=b''
    while True:
        b=n&0x7f; n>>=7
        out+=bytes([b|0x80 if n else b])
        if not n: return out
def field(f,t,v): return varint(f<<3|t)+(varint(v) if t==0 else varint(len(v))+v)
def visitor(region, ident=b'ZzAdCdEWX0I'):
    geo=field(1,2,region.encode())+field(2,2,field(3,2,b'')+field(4,0,92))
    pb=field(1,2,ident)+field(5,0,int(time.time()))+field(6,2,geo)
    return urllib.parse.quote(base64.urlsafe_b64encode(pb).decode())
def search(vd, gl, params=None):
    body={"context":{"client":{"clientName":"WEB_REMIX","clientVersion":"1.20261130.07.00","hl":"en","gl":gl,"visitorData":vd}},"query":"never gonna give you up"}
    if params: body["params"]=params
    req=urllib.request.Request("https://music.youtube.com/youtubei/v1/search?prettyPrint=false",json.dumps(body).encode(),
        {"Content-Type":"application/json","User-Agent":UA,"Origin":"https://music.youtube.com","X-Goog-Visitor-Id":vd})
    s=urllib.request.urlopen(req,timeout=20).read().decode()
    kinds=re.findall(r'"text":"(Song|Video|Episode|Artist|Album|Playlist|Podcast)"', s)
    ctx=re.search(r'"visitorData":"([^"]+)"', s)
    return kinds[:12], len(re.findall(r'"text":"Song"', s))
import urllib.request as u
print("egress country:", json.loads(u.urlopen("https://ipinfo.io/json",timeout=10).read()).get("country"))
for region in ["KR","US"]:
    vd=visitor(region)
    print(region, "all:", search(vd, region), " songs-filter count:", search(vd, region, "EgWKAQIIAWoKEAkQBRAKEAMQBA%3D%3D")[1])
