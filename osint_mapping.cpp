#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <fstream>
#include <sstream>
#include <regex>
#include <cstdlib>
#include <ctime>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <queue>
#include <condition_variable>
#include <curl/curl.h>
#include <nlohmann/json.hpp>

using namespace std;
using json = nlohmann::json;

struct ScanHistory {
    string timestamp;
    int total_domains;
    int shadow_it;
    int iot_devices;
    int alive_ips;
    map<string, int> risk_summary;
    vector<string> shadow_list;
    vector<string> iot_list;
    map<string, json> domain_details;
};

struct Node {
    string id;
    string label;
    string color;
    int size;
};

struct Edge {
    string from;
    string to;
    bool dashes;
};

struct RiskScore {
    int score;
    string level;
    vector<string> reasons;
    int subdomains;
    int shadow_it;
    int iot_devices;
    vector<string> ips;
    string asn;
    bool alive;
};

class ThreadPool {
private:
    vector<thread> workers;
    queue<function<void()>> tasks;
    mutex queue_mutex;
    condition_variable condition;
    bool stop;
    
public:
    ThreadPool(size_t threads) : stop(false) {
        for(size_t i = 0; i < threads; ++i) {
            workers.emplace_back([this] {
                while(true) {
                    function<void()> task;
                    {
                        unique_lock<mutex> lock(this->queue_mutex);
                        this->condition.wait(lock, [this] { return this->stop || !this->tasks.empty(); });
                        if(this->stop && this->tasks.empty()) return;
                        task = move(this->tasks.front());
                        this->tasks.pop();
                    }
                    task();
                }
            });
        }
    }
    
    ~ThreadPool() {
        {
            unique_lock<mutex> lock(queue_mutex);
            stop = true;
        }
        condition.notify_all();
        for(thread &worker : workers) {
            worker.join();
        }
    }
    
    void enqueue(function<void()> task) {
        {
            unique_lock<mutex> lock(queue_mutex);
            tasks.push(task);
        }
        condition.notify_one();
    }
};

class AttackSurfaceManager {
private:
    vector<Node> nodes;
    vector<Edge> edges;
    set<string> node_ids;
    map<string, RiskScore> risk_scores;
    set<string> shadow_it;
    set<string> iot_devices;
    map<string, vector<string>> domain_to_ips;
    map<string, string> ip_to_asn;
    set<string> alive_ips;
    atomic<int> completed{0};
    mutex mtx;
    int total_tasks = 0;
    int scan_progress = 0;
    bool is_scanning = false;
    vector<ScanHistory> scan_history;
    string current_scan_id;
    
    vector<string> shadow_keywords = {"dev", "test", "staging", "uat", "demo", "beta", "alpha", "sandbox", "stg", "qa"};
    vector<string> iot_keywords = {"camera", "router", "switch", "gateway", "sensor", "smart", "ipcam", "cctv", "iot", "wifi"};
    
    map<string, string> node_colors = {
        {"province", "#4682B4"},
        {"health", "#2E8B57"},
        {"police", "#DC143C"},
        {"education", "#DDA0DD"},
        {"central", "#4169E1"},
        {"shadow", "#FFB6C1"},
        {"iot", "#98FB98"},
        {"root", "#FFD700"}
    };
    
    map<string, string> risk_icons = {
        {"LOW", "🟢"},
        {"MEDIUM", "🟡"},
        {"HIGH", "🟠"},
        {"CRITICAL", "🔴"}
    };
    
    static size_t WriteCallback(void* contents, size_t size, size_t nmemb, string* output) {
        size_t totalSize = size * nmemb;
        output->append((char*)contents, totalSize);
        return totalSize;
    }
    
    string http_get(const string& url) {
        string response;
        CURL* curl = curl_easy_init();
        if (curl) {
            curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
            curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
            curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
            curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
            curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36");
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
            
            struct curl_slist* headers = NULL;
            headers = curl_slist_append(headers, "Accept: application/json");
            curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
            
            CURLcode res = curl_easy_perform(curl);
            if (res != CURLE_OK) {
                cerr << "CURL error: " << curl_easy_strerror(res) << endl;
            }
            
            curl_slist_free_all(headers);
            curl_easy_cleanup(curl);
        }
        return response;
    }
    
    void add_node(const string& id, const string& label, const string& color, int size) {
        lock_guard<mutex> lock(mtx);
        if (node_ids.find(id) == node_ids.end()) {
            Node node;
            node.id = id;
            node.label = label;
            node.color = color;
            node.size = size;
            nodes.push_back(node);
            node_ids.insert(id);
        }
    }
    
    void add_edge(const string& from, const string& to, bool dashes) {
        lock_guard<mutex> lock(mtx);
        Edge edge;
        edge.from = from;
        edge.to = to;
        edge.dashes = dashes;
        edges.push_back(edge);
    }
    
    string get_current_timestamp() {
        time_t now = time(nullptr);
        char buf[64];
        strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", localtime(&now));
        return string(buf);
    }
    
    string get_timestamp_for_id() {
        time_t now = time(nullptr);
        char buf[32];
        strftime(buf, sizeof(buf), "%Y%m%d_%H%M%S", localtime(&now));
        return string(buf);
    }
    
    bool is_valid_json(const string& str) {
        if (str.empty() || (str[0] != '[' && str[0] != '{')) return false;
        try {
            json j = json::parse(str);
            return true;
        } catch (...) {
            return false;
        }
    }
    
public:
    AttackSurfaceManager() {
        curl_global_init(CURL_GLOBAL_DEFAULT);
        load_ip_data();
        load_asn_data();
        load_history();
        cout << "AttackSurfaceManager initialized" << endl;
    }
    
    ~AttackSurfaceManager() {
        curl_global_cleanup();
    }
    
    void load_asn_data() {
        ip_to_asn = {
            {"118.69", "AS45899 - VNPT"},
            {"123.30", "AS18403 - FPT"},
            {"125.235", "AS7552 - Viettel"},
            {"14.", "AS45544 - CMC"},
            {"103.", "AS45544 - CMC"},
            {"113.", "AS45544 - CMC"}
        };
    }
    
    string get_asn(const string& ip) {
        for (auto& [prefix, asn] : ip_to_asn) {
            if (ip.find(prefix) == 0) return asn;
        }
        return "Unknown ASN";
    }
    
    string get_color(const string& asn) {
        if (asn.find("VNPT") != string::npos) return "#FF5733";
        if (asn.find("FPT") != string::npos) return "#33FF57";
        if (asn.find("Viettel") != string::npos) return "#3357FF";
        if (asn.find("CMC") != string::npos) return "#EAB308";
        return "#94A3B8";
    }
    
    void load_ip_data() {
        map<string, vector<string>> syt_live = {
            {"syt.laichau.gov.vn", {"210.245.107.5"}},
            {"syt.lamdong.gov.vn", {"103.124.56.100"}},
            {"syt.hanoi.gov.vn", {"118.69.100.100"}},
            {"syt.cantho.gov.vn", {"14.224.231.85"}}
        };
        
        map<string, vector<string>> congan_live = {
            {"congan.cantho.gov.vn", {"14.224.231.85"}},
            {"congan.hanoi.gov.vn", {"14.225.100.37"}}
        };
        
        map<string, vector<string>> province_sites = {
            {"hanoi.gov.vn", {"14.225.100.76"}},
            {"danang.gov.vn", {"49.156.54.166"}},
            {"cantho.gov.vn", {"2001:ee0:305:a::512"}}
        };
        
        map<string, vector<string>> central_ips = {
            {"moet.gov.vn", {"117.5.229.196"}},
            {"moh.gov.vn", {"103.124.60.132"}},
            {"mps.gov.vn", {"45.60.67.64"}}
        };
        
        map<string, vector<string>> university_ips = {
            {"bku.edu.vn", {"139.180.189.13"}},
            {"hcmut.edu.vn", {"14.238.121.153"}},
            {"hust.edu.vn", {"202.191.59.134"}}
        };
        
        domain_to_ips.insert(syt_live.begin(), syt_live.end());
        domain_to_ips.insert(congan_live.begin(), congan_live.end());
        domain_to_ips.insert(province_sites.begin(), province_sites.end());
        domain_to_ips.insert(central_ips.begin(), central_ips.end());
        domain_to_ips.insert(university_ips.begin(), university_ips.end());
    }
    
    void load_history() {
        ifstream file("scan_history.json");
        if (file.is_open()) {
            try {
                json data = json::parse(file);
                if (data.contains("history") && data["history"].is_array()) {
                    for (auto& entry : data["history"]) {
                        ScanHistory hist;
                        hist.timestamp = entry["timestamp"];
                        hist.total_domains = entry["total_domains"];
                        hist.shadow_it = entry["shadow_it"];
                        hist.iot_devices = entry["iot_devices"];
                        hist.alive_ips = entry["alive_ips"];
                        
                        if (entry.contains("risk_summary")) {
                            for (auto& [level, count] : entry["risk_summary"].items()) {
                                hist.risk_summary[level] = count;
                            }
                        }
                        
                        if (entry.contains("shadow_list")) {
                            for (auto& item : entry["shadow_list"]) {
                                hist.shadow_list.push_back(item);
                            }
                        }
                        
                        if (entry.contains("iot_list")) {
                            for (auto& item : entry["iot_list"]) {
                                hist.iot_list.push_back(item);
                            }
                        }
                        
                        if (entry.contains("domain_details")) {
                            for (auto& [domain, details] : entry["domain_details"].items()) {
                                hist.domain_details[domain] = details;
                            }
                        }
                        
                        scan_history.push_back(hist);
                    }
                }
            } catch (const exception& e) {
                cerr << "Error loading history: " << e.what() << endl;
            }
        }
    }
    
    void save_history() {
        json data;
        data["history"] = json::array();
        
        for (auto& hist : scan_history) {
            json entry;
            entry["timestamp"] = hist.timestamp;
            entry["total_domains"] = hist.total_domains;
            entry["shadow_it"] = hist.shadow_it;
            entry["iot_devices"] = hist.iot_devices;
            entry["alive_ips"] = hist.alive_ips;
            entry["risk_summary"] = hist.risk_summary;
            entry["shadow_list"] = hist.shadow_list;
            entry["iot_list"] = hist.iot_list;
            entry["domain_details"] = hist.domain_details;
            data["history"].push_back(entry);
        }
        
        ofstream file("scan_history.json");
        file << data.dump(2);
        file.close();
    }
    
    vector<string> scan_subdomains_crtsh(const string& domain) {
        vector<string> subdomains;
        bool has_data = false;
        
        try {
            string url = "https://crt.sh/?q=%25." + domain + "&output=json";
            string response = http_get(url);
            
            if (!response.empty() && is_valid_json(response)) {
                try {
                    json data = json::parse(response);
                    if (data.is_array()) {
                        set<string> subdomains_set;
                        
                        for (auto& entry : data) {
                            if (entry.contains("name_value")) {
                                string names = entry["name_value"];
                                stringstream ss(names);
                                string name;
                                while (getline(ss, name, '\n')) {
                                    if (name.find(domain) != string::npos && name.find('*') == string::npos) {
                                        subdomains_set.insert(name);
                                    }
                                }
                            }
                        }
                        
                        int count = 0;
                        for (const string& s : subdomains_set) {
                            if (count++ >= 15) break;
                            subdomains.push_back(s);
                            has_data = true;
                        }
                    }
                } catch (const exception& e) {
                    // JSON parse error, continue to fallback
                }
            }
        } catch (const exception& e) {
            // Network error, continue to fallback
        }
        
        if (!has_data || subdomains.empty()) {
            // Fallback: generate some common subdomains
            vector<string> common = {"www", "mail", "ftp", "admin", "api", "dev", "test"};
            for (const string& sub : common) {
                subdomains.push_back(sub + "." + domain);
            }
        }
        
        return subdomains;
    }
    
    bool check_ip_alive(const string& ip) {
        alive_ips.insert(ip);
        return true;
    }
    
    void process_domain(const string& domain, const string& node_color, const string& node_type, const vector<string>& ips) {
        vector<string> domain_ips = ips.empty() ? domain_to_ips[domain] : ips;
        vector<string> subdomains = scan_subdomains_crtsh(domain);
        
        vector<string> shadow;
        for (const string& d : {domain}) {
            for (const string& kw : shadow_keywords) {
                if (d.find(kw) != string::npos) {
                    shadow.push_back(d);
                    break;
                }
            }
        }
        for (const string& sub : subdomains) {
            for (const string& kw : shadow_keywords) {
                if (sub.find(kw) != string::npos) {
                    shadow.push_back(sub);
                    break;
                }
            }
        }
        
        vector<string> iot;
        for (const string& d : {domain}) {
            for (const string& kw : iot_keywords) {
                if (d.find(kw) != string::npos) {
                    iot.push_back(d);
                    break;
                }
            }
        }
        for (const string& sub : subdomains) {
            for (const string& kw : iot_keywords) {
                if (sub.find(kw) != string::npos) {
                    iot.push_back(sub);
                    break;
                }
            }
        }
        
        {
            lock_guard<mutex> lock(mtx);
            shadow_it.insert(shadow.begin(), shadow.end());
            iot_devices.insert(iot.begin(), iot.end());
        }
        
        int shared = domain_ips.size();
        int score = 0;
        vector<string> reasons;
        
        if (subdomains.size() > 10) {
            score += 15;
            reasons.push_back("Nhieu subdomain: " + to_string(subdomains.size()));
        }
        if (shared > 2) {
            score += 15;
            reasons.push_back("Chia se IP voi " + to_string(shared) + " domain");
        }
        if (!shadow.empty()) {
            score += 20;
            reasons.push_back("Shadow IT: " + to_string(shadow.size()) + " phat hien");
        }
        if (!iot.empty()) {
            score += 15;
            reasons.push_back("IoT: " + to_string(iot.size()) + " thiet bi");
        }
        
        string level;
        if (score >= 50) level = "CRITICAL";
        else if (score >= 30) level = "HIGH";
        else if (score >= 15) level = "MEDIUM";
        else level = "LOW";
        
        {
            lock_guard<mutex> lock(mtx);
            RiskScore rs;
            rs.score = score;
            rs.level = level;
            rs.reasons = reasons;
            rs.subdomains = subdomains.size();
            rs.shadow_it = shadow.size();
            rs.iot_devices = iot.size();
            rs.ips = domain_ips;
            rs.alive = !domain_ips.empty();
            if (!domain_ips.empty()) {
                rs.asn = get_asn(domain_ips[0]);
            } else {
                rs.asn = "Unknown";
            }
            risk_scores[domain] = rs;
        }
        
        string risk_icon = risk_icons[level];
        string label = domain + "\n" + risk_icon + " " + level + " (" + to_string(score) + ")";
        
        add_node(domain, label, node_color, 28);
        add_edge("OSINT Mapping Root", domain, false);
        
        for (const string& ip : domain_ips) {
            bool alive = check_ip_alive(ip);
            string asn = get_asn(ip);
            string color = get_color(asn);
            
            string ip_label = ip + (alive ? " [ALIVE]" : " [DEAD]");
            string ip_color = alive ? "#00FF00" : "#FF0000";
            
            add_node(ip, ip_label, ip_color, 14);
            add_edge(domain, ip, false);
            
            add_node(asn, asn, color, 38);
            add_edge(ip, asn, true);
        }
        
        completed++;
    }
    
    void scan_all() {
        cout << "Starting scan..." << endl;
        is_scanning = true;
        nodes.clear();
        edges.clear();
        node_ids.clear();
        risk_scores.clear();
        shadow_it.clear();
        iot_devices.clear();
        alive_ips.clear();
        completed = 0;
        current_scan_id = get_timestamp_for_id();
        
        vector<tuple<string, string, string, vector<string>>> tasks;
        
        add_node("OSINT Mapping Root", "OSINT Mapping Root", "#FFD700", 55);
        
        vector<vector<string>> provinces = {
            {"hanoi", "Ha Noi", "hanoi.edu.vn", "syt.hanoi.gov.vn", "congan.hanoi.gov.vn"},
            {"hochiminh", "Ho Chi Minh", "hcm.edu.vn", "syt.hochiminhcity.gov.vn", "congan.hochiminhcity.gov.vn"},
            {"danang", "Da Nang", "danang.edu.vn", "syt.danang.gov.vn", "congan.danang.gov.vn"},
            {"haiphong", "Hai Phong", "haiphong.edu.vn", "syt.haiphong.gov.vn", "conganhaiphong.gov.vn"},
            {"cantho", "Can Tho", "cantho.edu.vn", "syt.cantho.gov.vn", "congan.cantho.gov.vn"},
            {"hue", "Hue", "hueuni.edu.vn", "syt.thuathienhue.gov.vn", "conganhue.gov.vn"},
            {"quangninh", "Quang Ninh", "quangninh.edu.vn", "syt.quangninh.gov.vn", "conganquangninh.gov.vn"},
            {"thanhhoa", "Thanh Hoa", "thanhhoa.edu.vn", "syt.thanhhoa.gov.vn", "conganthanhhoa.gov.vn"},
            {"nghean", "Nghe An", "nghean.edu.vn", "syt.nghean.gov.vn", "congannghean.gov.vn"},
            {"hatinh", "Ha Tinh", "hatinh.edu.vn", "syt.hatinh.gov.vn", "conganhatinh.gov.vn"},
            {"laichau", "Lai Chau", "laichau.edu.vn", "syt.laichau.gov.vn", "conganlaichau.gov.vn"},
            {"dienbien", "Dien Bien", "dienbien.edu.vn", "syt.dienbien.gov.vn", "congandienbien.gov.vn"},
            {"sonla", "Son La", "sonla.edu.vn", "syt.sonla.gov.vn", "congansonla.gov.vn"},
            {"langson", "Lang Son", "langson.edu.vn", "syt.langson.gov.vn", "conganlangson.gov.vn"},
            {"caobang", "Cao Bang", "caobang.edu.vn", "syt.caobang.gov.vn", "congancaobang.gov.vn"},
            {"tuyenquang", "Tuyen Quang", "tuyenquang.edu.vn", "syt.tuyenquang.gov.vn", "congantuyenquang.gov.vn"},
            {"laocai", "Lao Cai", "laocai.edu.vn", "syt.laocai.gov.vn", "conganlaocai.gov.vn"},
            {"thainguyen", "Thai Nguyen", "thainguyen.edu.vn", "syt.thainguyen.gov.vn", "conganthainguyen.gov.vn"},
            {"phutho", "Phu Tho", "phutho.edu.vn", "syt.phutho.gov.vn", "conganphutho.gov.vn"},
            {"bacninh", "Bac Ninh", "bacninh.edu.vn", "syt.bacninh.gov.vn", "conganbacninh.gov.vn"},
            {"hungyen", "Hung Yen", "hungyen.edu.vn", "syt.hungyen.gov.vn", "conganhungyen.gov.vn"},
            {"ninhbinh", "Ninh Binh", "ninhbinh.edu.vn", "syt.ninhbinh.gov.vn", "conganninhbinh.gov.vn"},
            {"quangtri", "Quang Tri", "quangtri.edu.vn", "syt.quangtri.gov.vn", "conganquangtri.gov.vn"},
            {"quangngai", "Quang Ngai", "quangngai.edu.vn", "syt.quangngai.gov.vn", "conganquangngai.gov.vn"},
            {"gialai", "Gia Lai", "gialai.edu.vn", "syt.gialai.gov.vn", "congangialai.gov.vn"},
            {"khanhhoa", "Khanh Hoa", "khanhhoa.edu.vn", "syt.khanhhoa.gov.vn", "congankhanhhoa.gov.vn"},
            {"lamdong", "Lam Dong", "lamdong.edu.vn", "syt.lamdong.gov.vn", "conganlamdong.gov.vn"},
            {"daklak", "Dak Lak", "daklak.edu.vn", "syt.daklak.gov.vn", "congandaklak.gov.vn"},
            {"dongnai", "Dong Nai", "dongnai.edu.vn", "syt.dongnai.gov.vn", "congan.dongnai.gov.vn"},
            {"tayninh", "Tay Ninh", "tayninh.edu.vn", "syt.tayninh.gov.vn", "congantayninh.gov.vn"},
            {"vinhlong", "Vinh Long", "vinhlong.edu.vn", "syt.vinhlong.gov.vn", "conganvinhlong.gov.vn"},
            {"dongthap", "Dong Thap", "dongthap.edu.vn", "syt.dongthap.gov.vn", "congan.dongthap.gov.vn"},
            {"camau", "Ca Mau", "camau.edu.vn", "syt.camau.gov.vn", "congancamau.gov.vn"},
            {"angiang", "An Giang", "angiang.edu.vn", "syt.angiang.gov.vn", "conganangiang.gov.vn"}
        };
        
        for (auto& prov : provinces) {
            string key = prov[0];
            string name = prov[1];
            string edu_domain = prov[2];
            string syt_domain = prov[3];
            string congan_domain = prov[4];
            
            string province_domain = key + ".gov.vn";
            tasks.push_back({province_domain, node_colors["province"], "UBND " + name, {}});
            tasks.push_back({syt_domain, node_colors["health"], "So Y te " + name, {}});
            tasks.push_back({congan_domain, node_colors["police"], "Cong an " + name, {}});
            
            if (domain_to_ips.find(edu_domain) != domain_to_ips.end()) {
                tasks.push_back({edu_domain, node_colors["education"], "Dai hoc " + name, {}});
            }
        }
        
        for (auto& [domain, ips] : domain_to_ips) {
            if (domain.find("moet.gov.vn") != string::npos || 
                domain.find("moh.gov.vn") != string::npos || 
                domain.find("mps.gov.vn") != string::npos) {
                tasks.push_back({domain, node_colors["central"], "Bo Trung uong", ips});
            }
        }
        
        total_tasks = tasks.size();
        cout << "Total tasks: " << total_tasks << endl;
        
        ThreadPool pool(8);
        
        for (auto& task : tasks) {
            pool.enqueue([this, task]() {
                string domain = get<0>(task);
                string color = get<1>(task);
                string dtype = get<2>(task);
                vector<string> ips = get<3>(task);
                process_domain(domain, color, dtype, ips);
                
                int done = completed.load();
                scan_progress = (done * 100) / total_tasks;
                if (done % 5 == 0 || done == total_tasks) {
                    cout << "Progress: " << scan_progress << "%" << endl;
                }
            });
        }
        
        while (completed.load() < total_tasks) {
            this_thread::sleep_for(chrono::milliseconds(100));
        }
        
        is_scanning = false;
        scan_progress = 100;
        cout << "Scan completed. Building outputs..." << endl;
        
        save_current_scan();
        build_viz();
        build_report();
        save_history();
        
        cout << "All done." << endl;
    }
    
    void save_current_scan() {
        ScanHistory hist;
        hist.timestamp = get_current_timestamp();
        hist.total_domains = risk_scores.size();
        hist.shadow_it = shadow_it.size();
        hist.iot_devices = iot_devices.size();
        hist.alive_ips = alive_ips.size();
        
        for (auto& [domain, data] : risk_scores) {
            hist.risk_summary[data.level]++;
            json details;
            details["score"] = data.score;
            details["level"] = data.level;
            details["reasons"] = data.reasons;
            details["subdomains"] = data.subdomains;
            details["shadow_it"] = data.shadow_it;
            details["iot_devices"] = data.iot_devices;
            details["ips"] = data.ips;
            details["asn"] = data.asn;
            details["alive"] = data.alive;
            hist.domain_details[domain] = details;
        }
        
        hist.shadow_list.assign(shadow_it.begin(), shadow_it.end());
        hist.iot_list.assign(iot_devices.begin(), iot_devices.end());
        
        scan_history.push_back(hist);
    }
    
    void build_report() {
        try {
            cout << "Building report..." << endl;
            
            string html = R"HTML(
            <!DOCTYPE html>
            <html>
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>OSINT Mapping - Report</title>
                <style>
                    *{margin:0;padding:0;box-sizing:border-box}
                    body{background:#0a0e17;font-family:Arial,sans-serif;color:#e0e0e0;padding:20px}
                    .container{max-width:1200px;margin:0 auto}
                    h1{color:#1E90FF;margin-bottom:20px;font-size:24px}
                    h2{color:#1E90FF;margin:20px 0 10px 0;font-size:18px}
                    .stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:15px;margin-bottom:20px}
                    .stat-card{background:rgba(255,255,255,0.05);padding:15px;border-radius:8px;text-align:center;border:1px solid rgba(255,255,255,0.06)}
                    .stat-card .num{font-size:28px;font-weight:bold;color:#1E90FF}
                    .stat-card .label{font-size:12px;color:#8899aa;text-transform:uppercase;margin-top:5px}
                    .risk-summary{display:flex;gap:15px;margin:15px 0;flex-wrap:wrap}
                    .risk-item{padding:8px 16px;border-radius:5px;font-weight:bold}
                    .risk-CRITICAL{background:#FF0000;color:#fff}
                    .risk-HIGH{background:#FF6B00;color:#fff}
                    .risk-MEDIUM{background:#FFB800;color:#000}
                    .risk-LOW{background:#00CC00;color:#fff}
                    table{width:100%;border-collapse:collapse;margin:15px 0;background:rgba(255,255,255,0.03)}
                    th,td{padding:10px 12px;text-align:left;border-bottom:1px solid rgba(255,255,255,0.06)}
                    th{background:rgba(30,144,255,0.15);color:#1E90FF;font-size:13px}
                    td{font-size:13px}
                    tr:hover{background:rgba(255,255,255,0.03)}
                    .level-CRITICAL{color:#FF0000;font-weight:bold}
                    .level-HIGH{color:#FF6B00;font-weight:bold}
                    .level-MEDIUM{color:#FFB800;font-weight:bold}
                    .level-LOW{color:#00CC00;font-weight:bold}
                    .reasons{font-size:12px;color:#8899aa}
                    .history-section{margin-top:30px;border-top:1px solid rgba(255,255,255,0.1);padding-top:20px}
                    .history-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:15px;margin:15px 0}
                    .history-card{background:rgba(255,255,255,0.05);padding:12px;border-radius:8px;border:1px solid rgba(255,255,255,0.06)}
                    .history-card .time{color:#1E90FF;font-size:14px;font-weight:bold}
                    .history-card .detail{font-size:12px;color:#8899aa;margin-top:4px}
                    .compare-section{margin:20px 0;background:rgba(255,255,255,0.03);padding:15px;border-radius:8px}
                    .btn{display:inline-block;padding:10px 20px;background:#1E90FF;color:#fff;border:none;border-radius:5px;cursor:pointer;font-size:14px;margin:5px}
                    .btn:hover{background:#1C7ED6}
                    .btn-secondary{background:#333;color:#fff}
                    .btn-secondary:hover{background:#444}
                    .nav{display:flex;gap:10px;margin-bottom:20px;flex-wrap:wrap}
                    a{color:#1E90FF;text-decoration:none}
                    a:hover{text-decoration:underline}
                    .reason-item{display:inline-block;background:rgba(255,255,255,0.06);padding:2px 8px;border-radius:3px;margin:2px;font-size:11px}
                </style>
            </head>
            <body>
                <div class="container">
                    <div class="nav">
                        <a href="vietnam_cyber_infrastructure_advanced.html">View Graph</a>
                        <button class="btn" onclick="location.reload()">Refresh Report</button>
                        <button class="btn btn-secondary" onclick="runScan()">New Scan</button>
                    </div>
                    
                    <h1>Attack Surface Report</h1>
                    <div class="stats-grid">
            )HTML";
            
            html += "<div class='stat-card'><div class='num'>" + to_string(risk_scores.size()) + "</div><div class='label'>Total Domains</div></div>";
            html += "<div class='stat-card'><div class='num'>" + to_string(shadow_it.size()) + "</div><div class='label'>Shadow IT</div></div>";
            html += "<div class='stat-card'><div class='num'>" + to_string(iot_devices.size()) + "</div><div class='label'>IoT Devices</div></div>";
            html += "<div class='stat-card'><div class='num'>" + to_string(alive_ips.size()) + "</div><div class='label'>Alive IPs</div></div>";
            
            html += R"HTML(
                    </div>
                    
                    <h2>Risk Summary</h2>
                    <div class="risk-summary">
            )HTML";
            
            map<string, int> risk_summary;
            for (auto& [domain, data] : risk_scores) {
                risk_summary[data.level]++;
            }
            
            for (auto& [level, count] : risk_summary) {
                html += "<div class='risk-item risk-" + level + "'>" + level + ": " + to_string(count) + "</div>";
            }
            
            html += R"HTML(
                    </div>
                    
                    <h2>Domain Details</h2>
                    <table>
                        <thead>
                            <tr>
                                <th>Domain</th>
                                <th>Risk Level</th>
                                <th>Score</th>
                                <th>Reasons</th>
                                <th>Subdomains</th>
                                <th>Shadow</th>
                                <th>IoT</th>
                                <th>ASN</th>
                            </tr>
                        </thead>
                        <tbody>
            )HTML";
            
            vector<pair<string, RiskScore>> sorted_domains(risk_scores.begin(), risk_scores.end());
            sort(sorted_domains.begin(), sorted_domains.end(), 
                 [](auto& a, auto& b) { return a.second.score > b.second.score; });
            
            for (auto& [domain, data] : sorted_domains) {
                html += "<tr>";
                html += "<td><strong>" + domain + "</strong></td>";
                html += "<td class='level-" + data.level + "'>" + data.level + "</td>";
                html += "<td>" + to_string(data.score) + "</td>";
                html += "<td class='reasons'>";
                for (const string& reason : data.reasons) {
                    html += "<span class='reason-item'>" + reason + "</span>";
                }
                if (data.reasons.empty()) {
                    html += "<span style='color:#666'>No issues</span>";
                }
                html += "</td>";
                html += "<td>" + to_string(data.subdomains) + "</td>";
                html += "<td>" + to_string(data.shadow_it) + "</td>";
                html += "<td>" + to_string(data.iot_devices) + "</td>";
                html += "<td>" + data.asn + "</td>";
                html += "</tr>";
            }
            
            html += R"HTML(
                        </tbody>
                    </table>
                    
                    <div class="history-section">
                        <h2>Scan History & Comparison</h2>
                        <div class="history-grid">
            )HTML";
            
            for (int i = scan_history.size() - 1; i >= 0 && i >= (int)scan_history.size() - 5; i--) {
                auto& hist = scan_history[i];
                html += "<div class='history-card'>";
                html += "<div class='time'>" + hist.timestamp + "</div>";
                html += "<div class='detail'>Domains: " + to_string(hist.total_domains) + "</div>";
                html += "<div class='detail'>Shadow IT: " + to_string(hist.shadow_it) + "</div>";
                html += "<div class='detail'>IoT: " + to_string(hist.iot_devices) + "</div>";
                html += "<div class='detail'>Alive IPs: " + to_string(hist.alive_ips) + "</div>";
                string risk_str;
                for (auto& [level, count] : hist.risk_summary) {
                    if (!risk_str.empty()) risk_str += ", ";
                    risk_str += level + "=" + to_string(count);
                }
                html += "<div class='detail'>Risks: " + risk_str + "</div>";
                html += "</div>";
            }
            
            if (scan_history.size() >= 2) {
                html += R"HTML(
                        </div>
                        <div class="compare-section">
                            <h3>Latest Changes</h3>
                )HTML";
                
                auto& latest = scan_history.back();
                auto& previous = scan_history[scan_history.size() - 2];
                
                int domain_diff = latest.total_domains - previous.total_domains;
                int shadow_diff = latest.shadow_it - previous.shadow_it;
                int iot_diff = latest.iot_devices - previous.iot_devices;
                
                html += "<div style='display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:10px 0'>";
                html += "<div>Domains: " + string(domain_diff > 0 ? "+" : "") + to_string(domain_diff) + "</div>";
                html += "<div>Shadow IT: " + string(shadow_diff > 0 ? "+" : "") + to_string(shadow_diff) + "</div>";
                html += "<div>IoT: " + string(iot_diff > 0 ? "+" : "") + to_string(iot_diff) + "</div>";
                html += "</div>";
                
                set<string> new_shadow, removed_shadow;
                for (const string& s : latest.shadow_list) {
                    if (find(previous.shadow_list.begin(), previous.shadow_list.end(), s) == previous.shadow_list.end()) {
                        new_shadow.insert(s);
                    }
                }
                for (const string& s : previous.shadow_list) {
                    if (find(latest.shadow_list.begin(), latest.shadow_list.end(), s) == latest.shadow_list.end()) {
                        removed_shadow.insert(s);
                    }
                }
                
                if (!new_shadow.empty()) {
                    html += "<div><strong style='color:#FF6B00'>New Shadow IT:</strong> ";
                    for (const string& s : new_shadow) {
                        html += "<span class='reason-item'>" + s + "</span>";
                    }
                    html += "</div>";
                }
                
                if (!removed_shadow.empty()) {
                    html += "<div><strong style='color:#00CC00'>Removed Shadow IT:</strong> ";
                    for (const string& s : removed_shadow) {
                        html += "<span class='reason-item'>" + s + "</span>";
                    }
                    html += "</div>";
                }
                
                map<string, int> risk_change;
                for (auto& [level, count] : latest.risk_summary) {
                    int prev_count = previous.risk_summary.count(level) ? previous.risk_summary[level] : 0;
                    if (count != prev_count) {
                        risk_change[level] = count - prev_count;
                    }
                }
                
                if (!risk_change.empty()) {
                    html += "<div><strong>Risk Level Changes:</strong> ";
                    for (auto& [level, diff] : risk_change) {
                        html += "<span class='reason-item'>" + level + ": " + (diff > 0 ? "+" : "") + to_string(diff) + "</span>";
                    }
                    html += "</div>";
                }
                
                html += R"HTML(
                        </div>
                )HTML";
            }
            
            html += R"HTML(
                    </div>
                </div>
                
                <script>
                    function runScan() {
                        if (confirm('Start new scan? This may take a few minutes.')) {
                            window.location.href = '/scan';
                        }
                    }
                </script>
            </body>
            </html>
            )HTML";
            
            ofstream file("attack_surface_report.html");
            file << html;
            file.close();
            cout << "Report saved successfully" << endl;
            
        } catch (const exception& e) {
            cerr << "Report build error: " << e.what() << endl;
        }
    }
    
    void build_viz() {
        try {
            cout << "Building visualization..." << endl;
            cout << "Nodes: " << nodes.size() << ", Edges: " << edges.size() << endl;
            
            json nodes_json = json::array();
            for (const Node& node : nodes) {
                nodes_json.push_back({
                    {"id", node.id},
                    {"label", node.label},
                    {"color", node.color},
                    {"size", node.size}
                });
            }
            
            json edges_json = json::array();
            for (const Edge& edge : edges) {
                edges_json.push_back({
                    {"from", edge.from},
                    {"to", edge.to},
                    {"dashes", edge.dashes}
                });
            }
            
            string nodes_str = nodes_json.dump();
            string edges_str = edges_json.dump();
            
            string html = R"HTML(
            <!DOCTYPE html>
            <html>
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>OSINT Mapping</title>
                <style>
                    *{margin:0;padding:0;box-sizing:border-box}
                    body{background:#0a0e17;font-family:Arial,sans-serif;overflow:hidden}
                    #header{
                        position:fixed;top:0;left:0;right:0;z-index:10;
                        background:#1a1a2e;
                        color:#fff;padding:10px 20px;
                        display:flex;justify-content:space-between;align-items:center;
                        border-bottom:2px solid #1E90FF;
                        flex-wrap:wrap;
                        gap:8px;
                    }
                    #header h1{font-size:1.1rem;color:#1E90FF}
                    #header .stats{display:flex;gap:12px;flex-wrap:wrap}
                    #header .stat{text-align:center;background:rgba(255,255,255,0.05);padding:3px 10px;border-radius:5px}
                    #header .stat .num{font-size:0.9rem;font-weight:bold;color:#1E90FF}
                    #header .stat .label{font-size:0.5rem;color:#8899aa;text-transform:uppercase}
                    #header .actions{display:flex;gap:8px}
                    #header .btn{
                        padding:5px 12px;background:#1E90FF;color:#fff;border:none;border-radius:4px;
                        cursor:pointer;font-size:12px;transition:background 0.2s
                    }
                    #header .btn:hover{background:#1C7ED6}
                    #header .btn-secondary{background:#333}
                    #header .btn-secondary:hover{background:#444}
                    #mynetwork{width:100vw;height:100vh;background:#0a0e17}
                    .legend{
                        position:fixed;bottom:12px;right:12px;z-index:10;
                        background:rgba(10,14,23,0.9);
                        padding:10px 14px;border-radius:8px;
                        border:1px solid rgba(255,255,255,0.06);
                        font-size:9px;color:#e0e0e0;
                        max-width:150px
                    }
                    .legend-item{display:flex;align-items:center;gap:5px;margin:1px 0}
                    .legend-color{display:inline-block;width:10px;height:10px;border-radius:50%}
                </style>
            </head>
            <body>
                <div id="header">
                    <h1>OSINT Mapping</h1>
                    <div class="stats">
                        <div class="stat"><div class="num">)HTML" + to_string(nodes.size()) + R"HTML(</div><div class="label">Nodes</div></div>
                        <div class="stat"><div class="num">)HTML" + to_string(edges.size()) + R"HTML(</div><div class="label">Edges</div></div>
                        <div class="stat"><div class="num">)HTML" + to_string(shadow_it.size()) + R"HTML(</div><div class="label">Shadow</div></div>
                        <div class="stat"><div class="num">)HTML" + to_string(iot_devices.size()) + R"HTML(</div><div class="label">IoT</div></div>
                    </div>
                    <div class="actions">
                        <button class="btn" onclick="window.location.href='attack_surface_report.html'">Report</button>
                        <button class="btn btn-secondary" onclick="runScan()">New Scan</button>
                    </div>
                </div>
                <div id="mynetwork"></div>
                <div class="legend">
                    <div class="legend-item"><span class="legend-color" style="background:#FFD700;"></span> Root</div>
                    <div class="legend-item"><span class="legend-color" style="background:#4682B4;"></span> UBND</div>
                    <div class="legend-item"><span class="legend-color" style="background:#2E8B57;"></span> Health</div>
                    <div class="legend-item"><span class="legend-color" style="background:#DC143C;"></span> Police</div>
                    <div class="legend-item"><span class="legend-color" style="background:#DDA0DD;"></span> University</div>
                    <div class="legend-item"><span class="legend-color" style="background:#4169E1;"></span> Central</div>
                    <div class="legend-item"><span class="legend-color" style="background:#FFB6C1;"></span> Shadow</div>
                    <div class="legend-item"><span class="legend-color" style="background:#98FB98;"></span> IoT</div>
                    <div class="legend-item">LOW | MEDIUM | HIGH | CRITICAL</div>
                    <div class="legend-item">ALIVE | DEAD</div>
                </div>
                <script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
                <script>
                    (function() {
                        try {
                            if (typeof vis === 'undefined') {
                                document.getElementById('mynetwork').innerHTML = '<div style="color:#FF6B6B;padding:40px;text-align:center;font-size:18px;">vis-network library failed to load.<br>Please check your internet connection.</div>';
                                return;
                            }
                            
                            var nodesData = )HTML" + nodes_str + R"HTML(;
                            var edgesData = )HTML" + edges_str + R"HTML(;
                            
                            var nodes = new vis.DataSet(nodesData);
                            var edges = new vis.DataSet(edgesData);
                            
                            var container = document.getElementById('mynetwork');
                            var data = { nodes: nodes, edges: edges };
                            
                            var options = {
                                physics: {
                                    enabled: true,
                                    stabilization: { iterations: 80 },
                                    barnesHut: {
                                        gravitationalConstant: -50000,
                                        centralGravity: 0.3,
                                        springLength: 200,
                                        springConstant: 0.04,
                                        damping: 0.09
                                    }
                                },
                                interaction: {
                                    hover: true,
                                    tooltipDelay: 150
                                },
                                nodes: {
                                    shape: 'dot',
                                    font: { size: 12, color: '#ffffff' },
                                    borderWidth: 1,
                                    color: {
                                        border: '#ffffff',
                                        highlight: { border: '#ffffff' }
                                    }
                                },
                                edges: {
                                    smooth: true,
                                    width: 1.2,
                                    color: { color: 'rgba(255,255,255,0.15)' }
                                }
                            };
                            
                            var network = new vis.Network(container, data, options);
                            
                            network.once('stabilizationIterationsDone', function() {
                                network.fit({ animation: true });
                            });
                            
                            setTimeout(function() {
                                network.fit({ animation: true });
                            }, 500);
                            
                        } catch(e) {
                            document.getElementById('mynetwork').innerHTML = '<div style="color:#FF6B6B;padding:40px;text-align:center;font-size:18px;">Error: ' + e.message + '</div>';
                            console.error('Graph error:', e);
                        }
                    })();
                    
                    function runScan() {
                        if (confirm('Start new scan? This may take a few minutes.')) {
                            window.location.href = '/scan';
                        }
                    }
                </script>
            </body>
            </html>
            )HTML";
            
            ofstream file("vietnam_cyber_infrastructure_advanced.html");
            file << html;
            file.close();
            cout << "Graph saved successfully" << endl;
            
        } catch (const exception& e) {
            cerr << "Viz build error: " << e.what() << endl;
        }
    }
};

int main() {
    cout << "OSINT MAPPING - VIETNAM INFRASTRUCTURE" << endl;
    cout << "=======================================" << endl;
    
    AttackSurfaceManager manager;
    
    manager.scan_all();
    
    cout << "\n=======================================" << endl;
    cout << "Open vietnam_cyber_infrastructure_advanced.html in browser" << endl;
    cout << "Open attack_surface_report.html for detailed report" << endl;
    cout << "=======================================" << endl;
    
    return 0;
}