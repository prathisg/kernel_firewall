/*
 * src/nf_log.c
 * Netfilter runtime rules with IP / PORT / PROTO filtering via /proc.
 *
 * Rules syntax (via /proc/nf_rules):
 *   ADD [IP <dotted-ip>] [PORT <num>] [PROTO <TCP|UDP|ICMP>]
 *   DEL [IP <dotted-ip>] [PORT <num>] [PROTO <TCP|UDP|ICMP>]
 *   LIST
 *
 * Wildcards: omit a token to mean "any". e.g.
 *   ADD IP 1.2.3.4          -> block all protocols/ports for that IP
 *   ADD PORT 22             -> block port 22 for any IP
 *   ADD PROTO ICMP          -> block all ICMP
 *   ADD IP 1.2.3.4 PORT 80  -> block traffic involving IP 1.2.3.4 and port 80
 *
 * The module maintains per-rule match counters and global stats at /proc/nf_stats.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/inet.h>       /* in4_pton */
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/ctype.h>

#define PROC_STATS "nf_stats"
#define PROC_RULES "nf_rules"
#define MAX_LINE   256

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Bharadwaj");
MODULE_DESCRIPTION("Netfilter: runtime rules with IP/PORT/PROTO via /proc");

/* rule structure */
struct blocked_rule {
    struct list_head list;
    __be32 ip;          /* network order; 0 = any */
    __be16 port;        /* network order; 0 = any */
    u8 proto;           /* 0 = any, use IPPROTO_TCP/IPPROTO_UDP/IPPROTO_ICMP */
    atomic64_t matched;
};

static LIST_HEAD(rule_list);
static DEFINE_MUTEX(rule_lock);

static atomic64_t counter_dropped;
static atomic64_t counter_accepted;

static struct proc_dir_entry *proc_rules_entry = NULL;
static struct proc_dir_entry *proc_stats_entry = NULL;

static struct nf_hook_ops nfho_prerouting;
static struct nf_hook_ops nfho_localout;

/* helper: case-insensitive strcmp for short tokens */
static int iequals(const char *a, const char *b)
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
        a++; b++;
    }
    return *a == '\0' && *b == '\0';
}

/* find first matching rule for packet tuple */
static struct blocked_rule *find_matching_rule(__be32 saddr, __be32 daddr,
                                               __be16 sport, __be16 dport, u8 proto)
{
    struct blocked_rule *r;
    list_for_each_entry(r, &rule_list, list) {
        int ip_ok = 0, port_ok = 0, proto_ok = 0;

        /* IP match: rule.ip==0 (any) or matches src/dst */
        if (r->ip == 0) ip_ok = 1;
        else if (r->ip == saddr || r->ip == daddr) ip_ok = 1;

        /* Proto match */
        if (r->proto == 0) proto_ok = 1;
        else if (r->proto == proto) proto_ok = 1;

        /* Port match: if rule.port==0 => any; else check sport/dport */
        if (r->port == 0) port_ok = 1;
        else if (r->port == sport || r->port == dport) port_ok = 1;

        if (ip_ok && proto_ok && port_ok)
            return r;
    }
    return NULL;
}

/* Netfilter hook */
static unsigned int nf_log_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
    struct iphdr *ih;
    __be32 saddr, daddr;
    u8 proto;
    __be16 sport = 0, dport = 0;
    struct blocked_rule *r;

    if (!skb)
        return NF_ACCEPT;

    ih = ip_hdr(skb);
    if (!ih)
        return NF_ACCEPT;

    saddr = ih->saddr;
    daddr = ih->daddr;
    proto = ih->protocol;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *th = tcp_hdr(skb);
        if (th) {
            sport = th->source;
            dport = th->dest;
        }
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *uh = udp_hdr(skb);
        if (uh) {
            sport = uh->source;
            dport = uh->dest;
        }
    } else {
        sport = dport = 0;
    }

    mutex_lock(&rule_lock);
    r = find_matching_rule(saddr, daddr, sport, dport, proto);
    if (r) {
        atomic64_inc(&r->matched);
        atomic64_inc(&counter_dropped);
        pr_info("nf_log: DROP %pI4:%u -> %pI4:%u proto=%u rule=%p\n",
                &saddr, ntohs(sport), &daddr, ntohs(dport), proto, r);
        mutex_unlock(&rule_lock);
        return NF_DROP;
    }
    mutex_unlock(&rule_lock);

    atomic64_inc(&counter_accepted);
    return NF_ACCEPT;
}

/* /proc read for stats */
static ssize_t stats_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
    char out[128];
    int len;

    if (*ppos > 0)
        return 0;

    len = scnprintf(out, sizeof(out),
                    "Dropped: %lld\nAccepted: %lld\n",
                    (long long)atomic64_read(&counter_dropped),
                    (long long)atomic64_read(&counter_accepted));

    if (copy_to_user(buf, out, len))
        return -EFAULT;

    *ppos += len;
    return len;
}

static const struct proc_ops stats_ops = {
    .proc_read = stats_read,
};

/* /proc read for rules: list rules and matched counters */
static ssize_t rules_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
    char *kbuf;
    int len = 0;
    struct blocked_rule *r;

    if (*ppos > 0)
        return 0;

    kbuf = kzalloc(PAGE_SIZE, GFP_KERNEL);
    if (!kbuf) return -ENOMEM;

    mutex_lock(&rule_lock);
    len += scnprintf(kbuf + len, PAGE_SIZE - len, "Rules:\n");
    list_for_each_entry(r, &rule_list, list) {
        const char *proto_s = r->proto == 0 ? "ANY" :
                              (r->proto == IPPROTO_TCP ? "TCP" :
                               (r->proto == IPPROTO_UDP ? "UDP" :
                                (r->proto == IPPROTO_ICMP ? "ICMP" : "OTHER")));
        len += scnprintf(kbuf + len, PAGE_SIZE - len,
                         "IP %pI4  PORT %u  PROTO %s  MATCHED %lld\n",
                         &r->ip, ntohs(r->port), proto_s, (long long)atomic64_read(&r->matched));
    }
    mutex_unlock(&rule_lock);

    if (len > count) len = count;
    if (copy_to_user(buf, kbuf, len)) {
        kfree(kbuf);
        return -EFAULT;
    }

    *ppos += len;
    kfree(kbuf);
    return len;
}

/* parse and accept ADD/DEL commands */
static ssize_t rules_write(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
    char kline[MAX_LINE];
    char token[32], val[64];
    char *p;
    __be32 ip = 0;
    __be16 port = 0;
    u8 proto = 0;
    char cmd[16];
    int rc;

    if (count == 0 || count >= MAX_LINE)
        return -EINVAL;
    if (copy_from_user(kline, buf, count))
        return -EFAULT;
    kline[count] = '\0';

    /* get command token */
    rc = sscanf(kline, "%15s", cmd);
    if (rc < 1)
        return -EINVAL;

    if (iequals(cmd, "LIST")) {
        /* LIST is a no-op on write */
        return count;
    }

    if (!iequals(cmd, "ADD") && !iequals(cmd, "DEL"))
        return -EINVAL;

    /* Walk the rest of the line, accept tokens in any order */
    p = kline;
    /* skip first token */
    p = strchr(p, ' ');
    if (p) p++;
    while (p && *p) {
        if (sscanf(p, "%31s %63s", token, val) < 2) break;

        if (iequals(token, "IP")) {
            if (!in4_pton(val, -1, (u8 *)&ip, -1, NULL))
                return -EINVAL;
        } else if (iequals(token, "PORT")) {
            unsigned long tmp;
            if (kstrtoul(val, 10, &tmp) || tmp > 65535) return -EINVAL;
            port = htons((u16)tmp);
        } else if (iequals(token, "PROTO")) {
            if (iequals(val, "TCP")) proto = IPPROTO_TCP;
            else if (iequals(val, "UDP")) proto = IPPROTO_UDP;
            else if (iequals(val, "ICMP")) proto = IPPROTO_ICMP;
            else return -EINVAL;
        } else {
            /* skip unknown */
        }

        /* advance p by two tokens we consumed */
        p = strchr(p, ' ');
        if (p) p++;
        p = strchr(p, ' ');
        if (p) p++;
    }

    /* Now ADD or DEL */
    if (iequals(cmd, "ADD")) {
        struct blocked_rule *r, *iter;
        r = kzalloc(sizeof(*r), GFP_KERNEL);
        if (!r) return -ENOMEM;
        INIT_LIST_HEAD(&r->list);
        r->ip = ip;
        r->port = port;
        r->proto = proto;
        atomic64_set(&r->matched, 0);

        mutex_lock(&rule_lock);
        /* avoid dup exact match */
        list_for_each_entry(iter, &rule_list, list) {
            if (iter->ip == r->ip && iter->port == r->port && iter->proto == r->proto) {
                mutex_unlock(&rule_lock);
                kfree(r);
                pr_info("nf_log: ADD: rule already exists\n");
                return count;
            }
        }
        list_add_tail(&r->list, &rule_list);
        mutex_unlock(&rule_lock);
        pr_info("nf_log: ADD rule ip=%pI4 port=%u proto=%u\n", &r->ip, ntohs(r->port), r->proto);
        return count;
    } else { /* DEL */
        struct blocked_rule *iter, *tmp;
        int found = 0;
        mutex_lock(&rule_lock);
        list_for_each_entry_safe(iter, tmp, &rule_list, list) {
            if (iter->ip == ip && iter->port == port && iter->proto == proto) {
                list_del(&iter->list);
                kfree(iter);
                found = 1;
            }
        }
        mutex_unlock(&rule_lock);
        if (found) pr_info("nf_log: DEL removed matching rule\n");
        else pr_info("nf_log: DEL: no matching rule\n");
        return count;
    }
}

static const struct proc_ops rules_ops = {
    .proc_read = rules_read,
    .proc_write = rules_write,
};

/* module init/exit */
static int __init nf_rules_init(void)
{
    atomic64_set(&counter_dropped, 0);
    atomic64_set(&counter_accepted, 0);

    proc_stats_entry = proc_create(PROC_STATS, 0444, NULL, &stats_ops);
    if (!proc_stats_entry) {
        pr_err("nf_log: failed to create /proc/%s\n", PROC_STATS);
        return -ENOMEM;
    }

    proc_rules_entry = proc_create(PROC_RULES, 0666, NULL, &rules_ops);
    if (!proc_rules_entry) {
        proc_remove(proc_stats_entry);
        pr_err("nf_log: failed to create /proc/%s\n", PROC_RULES);
        return -ENOMEM;
    }

    /* register PRE_ROUTING hook (incoming/routed) */
nfho_prerouting.hook = nf_log_hook;          /* your callback */
nfho_prerouting.hooknum = NF_INET_PRE_ROUTING;
nfho_prerouting.pf = PF_INET;
nfho_prerouting.priority = NF_IP_PRI_FIRST;

/* register LOCAL_OUT hook (packets generated locally) */
nfho_localout.hook = nf_log_hook;
nfho_localout.hooknum = NF_INET_LOCAL_OUT;
nfho_localout.pf = PF_INET;
nfho_localout.priority = NF_IP_PRI_FIRST;

/* register them */
if (nf_register_net_hook(&init_net, &nfho_prerouting) != 0) {
    pr_err("nf_log: could not register PRE_ROUTING hook\n");
    return -EINVAL;
}
if (nf_register_net_hook(&init_net, &nfho_localout) != 0) {
    /* unregister previously registered hook and fail cleanly */
    nf_unregister_net_hook(&init_net, &nfho_prerouting);
    pr_err("nf_log: could not register LOCAL_OUT hook\n");
    return -EINVAL;
}


    

    pr_info("nf_log: module loaded (IP/PORT/PROTO). /proc/%s and /proc/%s ready\n",
            PROC_RULES, PROC_STATS);
    return 0;
}

static void __exit nf_rules_exit(void)
{
    struct blocked_rule *r, *tmp;

    nf_unregister_net_hook(&init_net, &nfho_prerouting);
nf_unregister_net_hook(&init_net, &nfho_localout);


    if (proc_rules_entry) proc_remove(proc_rules_entry);
    if (proc_stats_entry) proc_remove(proc_stats_entry);

    mutex_lock(&rule_lock);
    list_for_each_entry_safe(r, tmp, &rule_list, list) {
        list_del(&r->list);
        kfree(r);
    }
    mutex_unlock(&rule_lock);

    pr_info("nf_log: module unloaded\n");
}

module_init(nf_rules_init);
module_exit(nf_rules_exit);

