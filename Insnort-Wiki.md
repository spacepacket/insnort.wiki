Welcome to the insnort wiki!

This repository contains instructions and the necessary files to turn Savvius Insight into an IDS/IPS with Snort. Although the specific integration is with a Savvius Insight device, it can also be used to create dashboards for snort events in any Ubuntu based ELK installation. 

First, the device. Savvius Insight is a one of a kind mini network monitoring appliance for remote office locations. It is the only appliance with the ELK stack built-in out of the box. However, Savvius Insight is also a powerful hardware and software platform. On the hardware side, it has a 4 core Intel Atom Rangely running at 1.7Ghz, 8Gigs of RAM, and a 128Gig SSD. On the software side it has the Savvius OmniEngine for capturing and analyzing network traffic, and ELK for viewing the analysis over time using the Kibana dashboards.

ELK (Elasticsearch, Logstash, and Kibana) is an open source software stack for parsing logs, storing them in a database, and displaying the data in different ways in web browser based dashboards. The ELK stack is great for displaying the analysis from the Savvius Capture Engine, and it is also great for other types of data as well. And since the Savvius Insight appliance already has ELK on it, and is typically connected inline to the network, why not take advantage of that. One type of data perfect for displaying in Kibana, and even correlating with the Savvius analysis, is IDS events. And the most popular IDS out there is Snort, and its open source. So that is why I think Savvius Insight, ELK, and Snort are a match made in heaven.   

Installing snort onto Savvius Insight is pretty straight forward. However, to be clear, this is not a detailed instruction guide on how to install and configure snort. There are many of those sites on the internet already. My go to is here: https://www.digitalocean.com/community/tutorials/how-to-install-elasticsearch-logstash-and-kibana-elk-stack-on-ubuntu-14-04.

**Persist**

But first, before installing any new software onto Savvius Insight, persist has to be enabled so that when the device is rebooted, the newly installed software will still be there. To enable persist, ssh into the device, open the file /boot/grub/menu.lst, and add the word PERSIST to the end of the kernel line as shown below.

<pre>
serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1
terminal --timeout=10 serial console
default=3
timeout=5
hiddenmenu

title Savvius Insight 9.2.2 (9.2.2-13-v1)
        root (hd0,0)
        kernel /boot/vmlinuz-insight-9.2.2-13-v1 root=LABEL=BOOT module=insight-9.2.2-13-v1 boot=live ip=frommedia live-config=hostname,locales,openssh-server live-media-path=images nofastboot noeject quickreboot silent biosdevname=0 console=tty1 console=ttyS0,115200n8 PERSIST     
initrd /boot/initrd-insight-9.2.2-13-v1
</pre>

If you have upgraded your Savvius Insight to a new version, add PERSIST to the most recent entry, or to all of them. Save the file and reboot. This is important! Do not install anything until you reboot, or you will lose it. 

**Snort**

After the reboot, ssh or putty back into the device and run the following commands to install snort:

<pre>
sudo apt-get update
sudo apt-get install snort
</pre>

This is also not a tutorial on snort, but here are the steps I used to configure it. When snort is running you can do a ps and see all of the parameters it uses.  By default, snort writes alerts to a binary unified2 formatted file, which is not what we want for this use case. So kill snort, and run it with the ‘-A fast’ parameter in order to create simple logs in /var/log/snort/alert. I believe that along with lots of others ways to customize snort, you can also configure it for -A fast most in the snort.conf file. Below is an example of what your snort command might look like.

<pre>
/usr/sbin/snort -m 027 -D -d -l /var/log/snort -u snort -g snort -c /etc/snort/snort.conf -S HOME_NET=[10.4.0.0/16] -A fast -i bridge
</pre>

Once snort is running with the -A fast parameter, tail your /var/log/snort/alert file and ensure that you have alerts in there that look something like this:

<pre>
08/16-15:29:14.083072  [**] [1:2925:3] INFO web bug 0x0 gif attempt [**] [Classification: Misc activity] [Priority: 3] {TCP} 162.248.16.24:80 -> 10.4.2.52:63901
</pre>

**Logstash**

The next step is to configure logstash. We already have logstash installed, and it is already configured to parse csv logs from the savvius capture engine.  Now we are going to tell it what to do with our snort logs. In order to get logstash to pick up the snort logs and put them into the elasticsearch database you will need to put a SnortLogstash.conf file in the /etc/logstash/conf.d folder. The file does not have to be called snort.conf, but it makes sense to call it that. Describing the anatomy of a logstash configuration file is beyond the scope of this writing, so copy the following content into it, and save the file. The file is also part of the download called SnortLogstash.conf.

Snort rules can be written that output all kinds of text, in all kinds of formats, that would not conform to the regex match in the SnortLogstash.conf. If you enable or write new rules that have a different format, you can add match entries in the grok section to support them. In the grok section section below, there are two match entries already. One is for TCP which has ports, and one for all other protocols which do not have ports. 

<pre>
input {
        file {
                path => "/var/log/snort/alert"
                type => snort
                start_position => "beginning"
        }
}

filter {
   if ([type] == "snort") {
        grok {
              match => { "message" => "^%{DATA:logtimestamp}\s+\[\*\*\]\s+\[%{INT:gid}:%{INT:sid}:%{INT:rid}\]\s+%{DATA:alert}\s\[\*\*\]\s+\[Classification:\s+%{DATA:classification}\]\s+\[Priority:\s+%{INT:priority}\]\s+\{%{DATA:protocol}\}\s+%{IP:SrcIp}:%{INT:SrcPort}\s+->\s+%{IP:DstIp}:%{INT:DstPort}" }
              match => { "message" => "^%{DATA:logtimestamp}\s+\[\*\*\]\s+\[%{INT:gid}:%{INT:sid}:%{INT:rid}\]\s+%{DATA:alert}\s\[\*\*\]\s+\[Classification:\s+%{DATA:classification}\]\s+\[Priority:\s+%{INT:priority}\]\s+\{%{DATA:protocol}\}\s+%{IP:SrcIp}\s+->\s+%{IP:DstIp}" }
        }
        date {
                locale => "en"
                match => ["logtimestamp", "MM/dd-HH:mm:ss.SSSSSS"]
                target => "@timestamp"
        }
        geoip {
                source => "SrcIp"
                target => "geoip"
                database => "/etc/logstash/GeoLiteCity.dat"
                add_field => [ "[geoip][coordinates]", "%{[geoip][longitude]}" ]
                add_field => [ "[geoip][coordinates]", "%{[geoip][latitude]}"  ]
        }
        mutate {
                convert => { "[geoip][coordinates]" => "float" }
        }
        mutate {
                convert => [ "SrcPort", "integer" ]
                convert => [ "DstPort", "integer" ]
                convert => [ "priority", "integer" ]
                remove_field => [ "message"]
        }
        if [protocol] == "TCP" {
                mutate { add_field => { "Flow" => "%{SrcIp}:%{SrcPort} - %{DstIp}:%{DstPort}" } }
        }
        else {
                mutate { add_field => { "Flow" => "%{SrcIp} - %{DstIp}" } }
        }
        if [priority] == 1 { mutate { add_field => { "severity" => "High" } } }
        if [priority] == 2 { mutate { add_field => { "severity" => "Medium" } } }
        if [priority] == 3 { mutate { add_field => { "severity" => "Low" } } }
   }
}

output {
   if ([type] == "snort") {
        elasticsearch {  hosts => ["localhost:9200"] }
   }
}
</pre>

Since logstash is already running, restart logstash with the following command: “service logstash restart“. When you do this on Savvius Insight, logstash will be using SnortLogstash.conf file as well as the existing savvius.conf.

**Kibana**

Ok, now it is time to create some Kibana dashboards to display our Snort data. But before we create the Snort dashboard, lets teach Kibana about our new snort data. This is done be going to the Kibana->Settings->Indices page and hitting the green Create button at the bottom. Once the new data starts going into ElasticSearch, the button should appear. If it does not, then call Houston, because there is a problem.

The process for creating a dashboard in Kibana is so easy … once you figure it out! Until then it is like, what? So, once again I am going to call out of scope on the detailed instructions for creating this dashboard, and instead just provide instructions for importing the dashboard that I whipped up. It is called SnortDashboard.json, and is one of the files in this repository. 

To import the dashboard, follow these instructions:

1. Download the SnortDashboard.json file to your machine
2. Go to the Kibana dashboards Setting->Objects page
3. Hit the "Export Everything" button to create a backup 
4. Hit the Import button
5. Select the SnortDashboard.json file

The Kibana UI might return an error. If so, Import the file again, and say yes to the questions about overwriting things.

From here you should be able to go to the Kibana Dashboard page and load the Snort Dashboard, and hopefully be very happy with the result. This is really just a starting point though. There is other snort data available that is not being displayed in the snort dashboard. To explore the snort data go to the Kibana->Discover page and type type:snort into filter bar. This will limit the events to just the snort events. On any one of the events, click the little arrow next to the event, which will open it up and display all of the fields for the snort events. These are the fields that can be used in visualizations.

To take the integration a step further with Savvius Insight, you can add the Snort Dashboard to the Dashboards panel that is on every Insight dashboard, and add the Dashboards Panel to the Snort Dashboard. This way, you can get to every dashboard from every dashboard. Yikes that was repetitive, but it will make sense once you have seen any of the Savvius Insight ELK dashboards.

Have fun, and if you do not have a Savvius Insight device yet, you can buy them on Amazon at https://www.amazon.com/Savvius-Insight-Network-Monitoring-Appliance/dp/B016APSVP4

Screenshot of Snort Dashboard in Kibana:

![Snort Kibana Dashboard](https://raw.githubusercontent.com/spacepacket/hindsight/master/SnortDashboard.gif)

**Performance**

Savvius Insight is designed for small to medium sized remote office/retail/warehouse locations, where it can be connected inline to a 1G network, and pass 1G through the bridge, and process 100Mbps of it. Most networks like these are running well below 50Gbps, maybe around 20Gbps. But at full capacity, Savvius Insight is working really hard, using most of the memory, and firing on all cores. So the question becomes, what effect does adding Snort into the mix have on performance? This is an important question, because if you have Savvius Insight connected inline to your network, you do not want to overload it, and risk losing packets going through the bridge. Having said that, I have not seen a case where Insight did not pass all the packets through the bridge, even if packets were dropped in analysis. What I have seen though, when adding more software, is for memory usage to go beyond 8G, which results in swapping, which slows things down. An option to avoid that is to increase the RAM from 8G to 16G. 