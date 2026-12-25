"""Presentation for the S/C HTTPS console."""
import base64
import hashlib
from html import escape


ROUTE_CHANGE_NOTICE = ('<p>增减出口配对或子网授权时，客户端会重建隧道（TUN）和路由。'
                       '重建期间，流量可能短暂通过本机原有的网络连接直接发出。</p>')


CSS = """
.auth form{grid-template-columns:minmax(0,1fr)}.auth input{width:100%;min-width:0}.compact{table-layout:fixed}.compact th:first-child{width:35%}
@media(max-width:600px){.scroll table.wide{min-width:540px}.scroll{border-radius:8px}.wide th,.wide td{word-break:normal!important;overflow-wrap:normal!important}}
*{box-sizing:border-box}html{color-scheme:light;background:#edf2f4;color:#172e37;font:16px/1.65 system-ui,"Microsoft YaHei",sans-serif}body{margin:0}header{background:#102f39;color:white;border-bottom:4px solid #47bea8}nav,main{max-width:1120px;margin:auto;padding:0 5vw}nav{min-height:76px;display:flex;align-items:center;gap:24px;flex-wrap:wrap}nav strong{margin-right:auto;letter-spacing:.05em}nav strong b{background:#79dbc2;color:#143b41;padding:5px 9px;border-radius:6px;margin-right:10px}nav a{color:#e2f6f2}a{color:#06645c;text-underline-offset:4px}main{padding-top:36px;padding-bottom:72px}h1{font-size:clamp(1.8rem,4vw,2.8rem);letter-spacing:-.04em;line-height:1.2;margin:0 0 24px}h2{font-size:1.15rem;margin:0 0 14px}section{background:white;border:1px solid #cedbdd;border-radius:14px;padding:clamp(16px,3vw,30px);margin:16px 0;box-shadow:0 4px 14px #102f3908}.auth{max-width:460px;margin:6vh auto}.auth form,label{display:grid;gap:6px}form{display:flex;align-items:end;gap:14px;flex-wrap:wrap}label{font-weight:600;min-width:0}input,select,button{font:inherit;border-radius:7px;padding:9px 12px;max-width:100%}input,select{color:inherit;background:#fcfdfd;border:1px solid #9bafb4}button{border:0;background:#096b60;color:white;font-weight:650;cursor:pointer}button:disabled{background:#627477;cursor:default}button:hover:enabled{background:#074b45}:focus-visible{outline:3px solid #cb7303;outline-offset:3px}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;text-align:left}th,td{padding:12px 10px;border-bottom:1px solid #dce6e6}th{background:#eef5f4;color:#365951;font-size:.88rem}td{overflow-wrap:anywhere}code{display:block;padding:14px;background:#eef5f4;overflow-wrap:anywhere;margin:10px 0}small,.empty{color:#536971}.empty{padding:16px;background:#f4f7f7;border-radius:8px}details{margin:12px 0}summary{cursor:pointer;color:#854326}details form{margin-top:12px}output{display:block;color:#006057}p{margin:10px 0}input[readonly]{width:100%;font-family:monospace}@media(max-width:600px){nav{gap:14px;min-height:60px}main{padding-top:24px}th,td{padding:8px}form label{width:100%}.auth{margin:16px auto}}
"""
JS = """
document.addEventListener('click',async event=>{
 const target=event.target.dataset.copy;
 if(!target)return;
 const field=document.getElementById(target);
 const value=field.value || field.textContent;
 const output=document.querySelector('output');
 try{await navigator.clipboard.writeText(value);output.textContent='已复制';}
 catch{if(field.select)field.select();else{const range=document.createRange();range.selectNodeContents(field);getSelection().removeAllRanges();getSelection().addRange(range);}output.textContent='已选中，请手动复制';}
});
"""


def hashed(value):
    return base64.b64encode(hashlib.sha256(value.encode()).digest()).decode()


CSP = ("default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
       f"style-src 'sha256-{hashed(CSS)}'; script-src 'sha256-{hashed(JS)}'")


def document(body, session):
    links = '<a href="/devices">我的设备</a>' if session else '<a href="/">登录</a><a href="/signup">注册</a>'
    if session and session.get('admin'):
        links += '<a href="/admin">管理中心</a>'
    return (f'<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>AXIS · 网络控制台</title><style>{CSS}</style>'
            f'</head><body><header><nav aria-label="主导航"><strong><b>AXIS</b>网络控制台</strong>{links}</nav>'
            f'</header><main>{body}</main><script>{JS}</script></body></html>').encode()


def auth(path):
    signup = path == '/signup'
    title = '注册账户' if signup else '管理员登录' if path == '/admin/login' else '登录账户'
    hint = '<small>可用英文字母、数字、下划线和连字符，最多 64 字符。</small>' if signup else ''
    limits = 'minlength="16" maxlength="256" autocomplete="new-password"' if signup else 'autocomplete="current-password"'
    action = '/signup' if signup else '/login'
    return (f'<section class="auth"><h1>{title}</h1><form method="post" action="{action}">'
            f'<label>用户名<input required name="user" autocomplete="username"></label>{hint}'
            f'<label>密码{"（16 至 256 字符）" if signup else ""}<input required type="password" name="password" {limits}></label>'
            f'<button>{title}</button></form><p><a href="{"/" if signup else "/signup"}">'
            f'{"已有账户，前往登录" if signup else "注册新账户"}</a></p></section>')


def table(headers, rows, empty):
    if not rows:
        return f'<p class="empty">{empty}</p>'
    head = ''.join(f'<th scope="col">{h}</th>' for h in headers)
    data = ''.join('<tr>'+''.join(f'<td>{v}</td>' for v in row)+'</tr>' for row in rows)
    return f'<div class="scroll" tabindex="0" aria-label="表格，可横向滚动"><table class="{"wide" if len(headers)>3 else "compact"}"><thead><tr>{head}</tr></thead><tbody>{data}</tbody></table></div>'


def section(title, body):
    return f'<section><h2>{title}</h2>{body}</section>'


def confirmation(title, form):
    return f'<details><summary>{title}</summary>{form}</details>'


def device_list(devices, form=lambda *a: ''):
    rows = [(f'<a href="/devices/{d["id"]}">{escape(d["name"])}</a>', escape(d['address']),
             escape(d.get('state') or ('已撤销' if d['revoked'] else '已登记')),
             escape(d.get('last') or '—'), escape(d.get('usage') or '—'),
             form('device-retire', f'<input type="hidden" name="id" value="{d["id"]}">', '移除'))
            for d in devices]
    return table(['设备名称','网络地址','状态','最后活跃','流量','操作'], rows,
                 '暂无设备。领取入网 token 后，在设备上运行启动命令即可登记。')


def device_detail(d, form=lambda *a: ''):
    rows = [(label, escape(str(d[key]))) for key,label in [('id','设备 ID'),('owner','所属账户'),('address','网络地址'),('fingerprint','公钥指纹')]]
    rows.append(('登记状态','已撤销' if d['revoked'] else '已登记'))
    for key,label in (('state','当前状态'),('last','最后活跃'),('created','登记时间'),('usage','累计流量')):
        if key in d:
            rows.append((label, escape(str(d[key]))))
    body = '<h1>'+escape(d['name'])+'</h1>'+section('设备详情', table(['属性','值'],rows,''))
    body += section('重命名', form('device-rename',
                   f'<input type="hidden" name="id" value="{d["id"]}">'
                   '<label>设备名称<input required name="name" maxlength="64" '
                   f'value="{escape(d["name"])}"></label>', '保存'))
    grants = [(f'#{g[0]}', f'#{g[1]}', escape(g[2]), str(g[3])) for g in d.get('grants', [])]
    body += section('与其他设备的端口授权', '<p>端口授权由管理员分配。这里列出与本机相关的规则。</p>' +
                    table(['源设备','目标设备','协议','端口'], grants, '本机暂无设备间授权'))
    if not d['revoked']:
        body += section('移除设备', '<p>移除后本机立即失去网络访问，相关授权一并撤销。重新接入需要新的 token。</p>' +
                        confirmation('移除该设备', form('device-retire', f'<input type="hidden" name="id" value="{d["id"]}">', '确认移除')))
    return body


def admin(db, users, devices, form, capacity_usage=None, capacity_tier=None):
    direct = db.execute('SELECT mode FROM sc_mode WHERE id=1').fetchone()[0] == 'direct'
    body = '<h1>管理中心</h1>'
    mode = '设备直连' if direct else '服务器转发'
    explanation = '业务在获授权设备之间直接传输。' if direct else '当前业务经服务端转发；版本升级不会自动切换网络模式。'
    body += section('当前网络模式', f'<p><strong>{mode}</strong> · {explanation}</p>')
    accounts = []
    for u in users:
        hidden = f'<input type="hidden" name="owner" value="{escape(u["owner"])}">'
        state = '已禁用' if u.get('disabled') else '正常'
        action = form('admin/disable', hidden, '禁用') if not u.get('disabled') else form('admin/enable', hidden, '启用')
        if u['owner'] != 'admin':
            role = '管理员' if u['role'] == 'admin' else '用户'
            action += form('admin/role', hidden + f'<input type="hidden" name="role" value="{"user" if u["role"]=="admin" else "admin"}">',
                           '降为普通用户' if u['role'] == 'admin' else '设为管理员')
        else:
            role = '管理员'
        action += form('admin/password', hidden + '<label>新密码<input type="password" name="password" '
                       'minlength="16" maxlength="256" autocomplete="new-password"></label>', '重置密码')
        accounts.append((escape(u['owner']), role, state, action))
    body += section('账户', table(['用户名','角色','状态','操作'], accounts, '暂无账户'))
    body += section('设备容量', f'<p>当前 {capacity_usage or 0} / 上限 {capacity_tier or "未设置"} 台 C。'
                    '扩容到更高档位前，hub 与全部在线客户端都须已支持新版名单。</p>'
                    + form('admin/capacity', '<label>档位<select name="tier">'
                           + ''.join(f'<option{" selected" if t == capacity_tier else ""}>{t}</option>' for t in (20, 50, 100))
                           + '</select></label>', '应用档位'))
    retired = {r[0] for r in db.execute('SELECT device FROM sc_retired')}
    options = []
    names = {}
    rows = []
    for d in devices:
        name = f'{escape(d["owner"])} / {escape(d["name"])} · #{d["id"]}'
        names[d['id']] = name
        active = not d['revoked'] and d['id'] not in retired
        if active:
            options.append(f'<option value="{d["id"]}">{name}</option>')
        rows.append((name,escape(d['address']), escape(d.get('state') or ('已登记' if active else '已撤销')), escape(d.get('last') or '—'), escape(d.get('usage') or '—'), d['desired'] or '—', d['applied'] if d['applied'] is not None else '—'))
    body += section('设备',table(['账户 / 设备','地址','状态','最后活跃','流量','目标版本','已应用'],rows,'暂无已登记设备'))
    desired, applied = db.execute('SELECT desired,applied FROM sc_policy').fetchone()
    applied = applied if applied is not None else '等待同步'
    grants = []
    for src,dst,proto,port in db.execute('SELECT src,dst,proto,port FROM sc_grants ORDER BY src,dst,proto,port'):
        fields = ''.join(f'<input type="hidden" name="{k}" value="{escape(str(v))}">' for k,v in [('src',src),('dst',dst),('proto',proto),('port',port)])
        grants.append((names.get(src,src), names.get(dst,dst),escape(proto),port,confirmation('撤销授权',form('admin/revoke',fields,'确认撤销授权'))))
    body += section('网络策略',f'<p>目标版本 {desired}　·　已应用 {applied}</p>'+table(['源设备','目标设备','协议','端口','操作'],grants,'暂无设备间授权规则'))
    if direct:
        labels = {'pending':'等待端侧确认','confirmed':'端侧已确认','lease_expired':'旧授权租约已到期'}
        receipts = [(names.get(r[0],r[0]),r[1],labels[r[2]]) for r in db.execute('SELECT device,required,status FROM sc_direct_status ORDER BY device')]
        body += section('直连端侧状态','<p>TCP 与 UDP 业务按协议、设备及目标端口授权。旧租约到期表示旧授权已阻断，不代表新授权已应用。支持 UDP 直连和显式 IPv4 TCP 候选。自动 TCP 打洞为实验性功能，默认关闭，须在 C 端使用 --peer-tcp-auto 显式启用；首次连接可能较慢。端侧确认表示配置已应用，不代表当前 TCP 路径在线。</p>'+table(['设备','要求版本','确认状态'],receipts,'等待签名配置'))
    def select(key,label):
        return f'<label>{label}<select required name="{key}"><option value="">选择设备</option>{"".join(options)}</select></label>'
    inputs = select('src','源设备')+select('dst','目标设备')+'<label>协议<select name="proto"><option>tcp</option><option>udp</option></select></label><label>目标端口<input required type="number" min="1" max="65535" name="port"></label>'
    body += section('添加授权','<p>选择同一账户的两台设备。</p>'+form('admin/grant',inputs,'添加授权'))
    return body + section('设备撤销',confirmation('撤销设备及其关联授权',form('admin/retire',select('device','设备'),'确认撤销设备')))


def subnets(db, owner, form, administrator=False):
    if db.execute('SELECT mode FROM sc_mode WHERE id=1').fetchone()[0] != 'direct':
        return section('IPv4 子网', '<p>当前使用服务器转发模式。子网声明与审批需要设备直连模式，暂未启用。</p>')
    rows = []
    for r in db.execute("""SELECT s.*,d.owner FROM sc_subnets s JOIN sc_devices d ON s.device=d.id"""):
        if not administrator and r['owner'] != owner:
            continue
        net = escape(r['prefix'])
        hidden = f'<input type="hidden" name="prefix" value="{net}">'
        action = ''
        if administrator:
            action = form('admin/subnet-approve',hidden,'批准') + form('admin/subnet-revoke',hidden,'撤销')
        elif r['approved']:
            fields = hidden + '<label>消费者设备 ID<input name="consumer" type="number" min="1" required></label><label>协议<select name="proto"><option>tcp</option><option>udp</option></select></label><label>服务端口<input name="port" type="number" min="1" max="65535" required></label>'
            action = form('subnet-grant',fields,'授权') + form('subnet-revoke',fields,'撤销消费者授权')
        grants = ', '.join(f"#{g[0]} {g[1]}/{g[2]}" for g in db.execute(
            'SELECT consumer,proto,port FROM sc_subnet_consumers WHERE prefix=?',(r['prefix'],)))
        rows.append((net, str(r['device']), escape(r['owner']), '已批准' if r['approved'] else '待批准', escape(grants), action))
    notice = '' if administrator else ROUTE_CHANGE_NOTICE
    return section('IPv4 子网', '<p>由出口设备声明，管理员批准后由同属主授权消费者。变更生效以端侧确认为准。</p>' + notice +
                   table(['网段','出口设备','属主','审批','消费者服务授权','操作'],rows,'暂无子网声明'))
