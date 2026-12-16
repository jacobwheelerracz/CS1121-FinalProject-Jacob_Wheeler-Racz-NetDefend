// NetDefend: Cybersecurity Network Defense Simulator - Jacob Wheeler-Racz

#include <algorithm>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <queue>
#include <stack>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace std;

// types

struct Device {
    int id = 0;
    string name;
    string type;
    int risk = 0;
    bool compromised = false;
};

struct Edge {
    int to;
    int weight;             // risk of this connection
};

struct Alert {
    int deviceId = 0;
    int severity = 0;       // 1 - 10
    string message;
    int seq = 0;
};

struct AlertOrder {
    bool operator()(const Alert& a, const Alert& b) const {
        if (a.severity != b.severity) return a.severity < b.severity;
        return a.seq > b.seq;
    }
};

struct PathResult {
    bool found = false;
    int totalRisk = 0;
    vector<int> path;       // device ids
};

enum SortKey { BY_RISK, BY_NAME, BY_TYPE, BY_ID };

enum UndoType {
    UNDO_ADD_DEVICE,
    UNDO_ADD_CONNECTION,
    UNDO_REMOVE_CONNECTION,
    UNDO_REMOVE_DEVICE,
    UNDO_SUBMIT_ALERT,
    UNDO_PROCESS_ALERT,
    UNDO_RESTORE
};

struct UndoAction {
    UndoType type = UNDO_ADD_DEVICE;
    string description;
    int a = 0;                  // device id 
    int b = 0;                  // second device
    int weight = 0;             // connection weight
    int oldRisk = 0; 
    bool oldCompromised = false;
    int seq = 0;               
    Device device; 
    vector<Edge> edges;  
    vector<Alert> alerts; 
    Alert alert;          
};

// helper functions

bool validType(const string& t) {
    return t == "computer" || t == "server" || t == "router";
}

// Removes the connection to 'to' from one device's list of connections.
void removeEdgeFromList(vector<Edge>& list, int to) {
    vector<Edge> kept;
    for (size_t i = 0; i < list.size(); i++)
        if (list[i].to != to) kept.push_back(list[i]);
    list = kept;
}

vector<string> splitWords(const string& line) {
    vector<string> words;
    string current = "";
    for (size_t i = 0; i < line.size(); i++) {
        char c = line[i];
        if (c == ' ' || c == '\t' || c == '\r') {
            if (current != "") words.push_back(current);
            current = "";
        } else {
            current += c;
        }
    }
    if (current != "") words.push_back(current);
    return words;
}

// True if the text is a whole number.
bool isNumber(const string& s) {
    if (s.empty()) return false;
    size_t start = (s[0] == '-') ? 1 : 0;
    if (start == s.size()) return false;
    for (size_t i = start; i < s.size(); i++)
        if (s[i] < '0' || s[i] > '9') return false;
    return true;
}

// merge sort

// True if device a should come before device b for the chosen sort.
bool comesBefore(const Device& a, const Device& b, SortKey key) {
    if (key == BY_RISK) return a.risk > b.risk;
    if (key == BY_NAME) return a.name < b.name;
    if (key == BY_TYPE) return a.type < b.type;
    return a.id < b.id;
}

void mergeSort(vector<Device>& v, vector<Device>& tmp, int lo, int hi, SortKey key) {
    if (hi - lo < 2) return;
    int mid = lo + (hi - lo) / 2;
    mergeSort(v, tmp, lo, mid, key);
    mergeSort(v, tmp, mid, hi, key);

    int i = lo, j = mid, k = lo;
    while (i < mid && j < hi) {
        if (comesBefore(v[j], v[i], key)) tmp[k++] = v[j++];
        else tmp[k++] = v[i++];
    }
    while (i < mid) tmp[k++] = v[i++];
    while (j < hi) tmp[k++] = v[j++];
    for (k = lo; k < hi; k++) v[k] = tmp[k];
}

// network

class Network {
public:
    // devices and connections
    bool addDevice(int id, const string& name, const string& type, int risk) {
        if (id < 1 || risk < 0 || risk > 10 || !validType(type)) return false;
        if (name.empty() || name.find_first_of(" \t\r\n") != string::npos) return false;
        if (devices.count(id) || nameToId.count(name)) return false; 
        Device d;
        d.id = id;
        d.name = name;
        d.type = type;
        d.risk = risk;
        rawAddDevice(d);
        log("Added " + type + " " + name);

        UndoAction u;
        u.type = UNDO_ADD_DEVICE;
        u.description = "add device " + name;
        u.a = id;
        undoStack.push(u);
        return true;
    }

    bool addConnection(int a, int b, int weight) {
        if (a == b || weight < 1 || weight > 10) return false;
        if (!devices.count(a) || !devices.count(b) || hasEdge(a, b)) return false;
        rawAddEdge(a, b, weight);
        log("Connected " + devices[a].name + " <-> " + devices[b].name);

        UndoAction u;
        u.type = UNDO_ADD_CONNECTION;
        u.description = "connect " + devices[a].name + " and " + devices[b].name;
        u.a = a;
        u.b = b;
        undoStack.push(u);
        return true;
    }

    bool removeConnection(int a, int b) {
        if (!hasEdge(a, b)) return false;
        int w = edgeWeight(a, b);
        rawRemoveEdge(a, b);
        log("Disconnected " + devices[a].name + " and " + devices[b].name);

        UndoAction u;
        u.type = UNDO_REMOVE_CONNECTION;
        u.description = "disconnect " + devices[a].name + " and " + devices[b].name;
        u.a = a;
        u.b = b;
        u.weight = w;
        undoStack.push(u);
        return true;
    }

    bool removeDevice(int id) {
        if (!devices.count(id)) return false;

        UndoAction u;                                   // save everything needed to undo
        u.type = UNDO_REMOVE_DEVICE;
        u.device = devices[id];
        u.description = "remove device " + u.device.name;
        u.a = id;
        u.edges = adj[id];
        removeAlerts(id, -1, u.alerts);                
        rawRemoveDevice(id);
        log("Removed " + u.device.name);
        undoStack.push(u);
        return true;
    }

    int findByName(const string& name) const {
        if (!nameToId.count(name)) return -1;
        return nameToId.at(name);
    }

    const Device* getDevice(int id) const {
        if (!devices.count(id)) return nullptr;
        return &devices.at(id);
    }

    string nameOf(int id) const {
        if (!devices.count(id)) return "?";
        return devices.at(id).name;
    }

    int deviceCount() const { return (int)devices.size(); }

    int connectionCount() const {
        int total = 0;
        for (const auto& p : adj) total += (int)p.second.size();
        return total / 2;                           
    }

    int nextFreeId() const {
        int best = 0;
        for (const auto& p : devices)
            if (p.first > best) best = p.first;
        return best + 1;
    }

    // alerts

    bool submitAlert(int deviceId, int severity, const string& message) {
        if (!devices.count(deviceId) || severity < 1 || severity > 10) return false;
        int seq = nextSeq++;
        alerts.push(Alert{deviceId, severity, message, seq});
        log("Alert queued (severity " + to_string(severity) + ") on " + nameOf(deviceId));

        UndoAction u;
        u.type = UNDO_SUBMIT_ALERT;
        u.description = "submit alert on " + nameOf(deviceId);
        u.seq = seq;
        undoStack.push(u);
        return true;
    }

    int pendingAlerts() const { return (int)alerts.size(); }

    // Pending alerts in the order they will be handled.
    vector<Alert> pendingAlertList() const {
        vector<Alert> out;
        priority_queue<Alert, vector<Alert>, AlertOrder> copy = alerts;
        while (!copy.empty()) {
            out.push_back(copy.top());
            copy.pop();
        }
        return out;
    }

    // Handles the most severe alert. Any alert raises the device's risk;
    // severity 7+ also marks the device compromised.
    bool processNextAlert(Alert& handled) {
        if (alerts.empty()) return false;
        handled = alerts.top();
        alerts.pop();
        if (!devices.count(handled.deviceId)) return true;   // device was removed; alert discarded

        Device& d = devices[handled.deviceId];
        UndoAction u;
        u.type = UNDO_PROCESS_ALERT;
        u.a = d.id;
        u.oldRisk = d.risk;
        u.oldCompromised = d.compromised;
        u.alert = handled;

        d.risk = min(10, d.risk + handled.severity / 3);
        if (handled.severity >= 7) d.compromised = true;
        log("Processed alert on " + d.name + (d.compromised ? " -> COMPROMISED" : " -> risk raised"));

        u.description = "process alert on " + d.name;
        undoStack.push(u);
        return true;
    }

    bool restoreDevice(int id) {
        if (!devices.count(id) || !devices[id].compromised) return false;
        devices[id].compromised = false;
        log("Restored " + devices[id].name);

        UndoAction u;
        u.type = UNDO_RESTORE;
        u.description = "restore " + devices[id].name;
        u.a = id;
        undoStack.push(u);
        return true;
    }

    // undo

    bool undoLast(string& description) {
        if (undoStack.empty()) return false;
        UndoAction u = undoStack.top();
        undoStack.pop();

        if (u.type == UNDO_ADD_DEVICE) {
            rawRemoveDevice(u.a);
        } else if (u.type == UNDO_ADD_CONNECTION) {
            rawRemoveEdge(u.a, u.b);
        } else if (u.type == UNDO_REMOVE_CONNECTION) {
            rawAddEdge(u.a, u.b, u.weight);
        } else if (u.type == UNDO_REMOVE_DEVICE) {
            rawAddDevice(u.device);
            for (size_t i = 0; i < u.edges.size(); i++)
                rawAddEdge(u.device.id, u.edges[i].to, u.edges[i].weight);
            for (size_t i = 0; i < u.alerts.size(); i++)
                alerts.push(u.alerts[i]);
        } else if (u.type == UNDO_SUBMIT_ALERT) {
            vector<Alert> ignored;
            removeAlerts(-1, u.seq, ignored);
        } else if (u.type == UNDO_PROCESS_ALERT) {
            devices[u.a].risk = u.oldRisk;
            devices[u.a].compromised = u.oldCompromised;
            alerts.push(u.alert);
        } else if (u.type == UNDO_RESTORE) {
            devices[u.a].compromised = true;
        }

        description = u.description;
        log("Undid: " + u.description);
        return true;
    }

    int undoDepth() const { return (int)undoStack.size(); }

    // BFS reachability

    // Compromised devices are blocked.
    bool isReachable(int start, int end) const {
        if (!usable(start) || !usable(end)) return false;
        unordered_set<int> seen;
        queue<int> q;
        q.push(start);
        seen.insert(start);
        while (!q.empty()) {
            int cur = q.front();
            q.pop();
            if (cur == end) return true;
            for (const Edge& e : adj.at(cur)) {
                if (!seen.count(e.to) && usable(e.to)) {
                    seen.insert(e.to);
                    q.push(e.to);
                }
            }
        }
        return false;
    }

    // Everything an attacker could touch starting at one device (worst case,
    // compromised devices do not block).
    vector<int> exposedFrom(int start) const {
        vector<int> order;
        if (!devices.count(start)) return order;
        unordered_set<int> seen;
        queue<int> q;
        q.push(start);
        seen.insert(start);
        while (!q.empty()) {
            int cur = q.front();
            q.pop();
            order.push_back(cur);
            for (const Edge& e : adj.at(cur)) {
                if (!seen.count(e.to)) {
                    seen.insert(e.to);
                    q.push(e.to);
                }
            }
        }
        return order;
    }

    //DFS networks

    vector<vector<int>> segments() const {
        vector<int> ids = sortedIds();
        unordered_set<int> seen;
        vector<vector<int>> result;
        for (size_t i = 0; i < ids.size(); i++) {
            int id = ids[i];
            if (seen.count(id)) continue;
            vector<int> group;
            stack<int> st;
            st.push(id);
            seen.insert(id);
            while (!st.empty()) {
                int cur = st.top();
                st.pop();
                group.push_back(cur);
                for (const Edge& e : adj.at(cur)) {
                    if (!seen.count(e.to)) {
                        seen.insert(e.to);
                        st.push(e.to);
                    }
                }
            }
            sort(group.begin(), group.end());
            result.push_back(group);
        }
        return result;
    }

    // Dijkstra
    // Step = connection weight + risk score of the device entered.
    // Compromised devices are skipped.

    PathResult lowestRiskPath(int start, int end) const {
        PathResult result;
        if (!usable(start) || !usable(end)) return result;

        unordered_map<int, int> dist;       // best known risk to reach each device
        unordered_map<int, int> prev;       // device came from
        for (const auto& p : devices) dist[p.first] = INT_MAX;

        // smallest cost comes out first
        priority_queue<pair<int, int>, vector<pair<int, int>>, greater<pair<int, int>>> pq;
        dist[start] = 0;
        pq.push(make_pair(0, start));

        while (!pq.empty()) {
            int d = pq.top().first;
            int cur = pq.top().second;
            pq.pop();
            if (d > dist[cur]) continue;
            if (cur == end) break;
            for (const Edge& e : adj.at(cur)) {
                if (!usable(e.to)) continue;
                int newCost = d + e.weight + devices.at(e.to).risk;
                if (newCost < dist[e.to]) {
                    dist[e.to] = newCost;
                    prev[e.to] = cur;
                    pq.push(make_pair(newCost, e.to));
                }
            }
        }

        if (dist[end] == INT_MAX) return result;
        result.found = true;
        result.totalRisk = dist[end];
        for (int at = end;; at = prev[at]) {
            result.path.push_back(at);
            if (at == start) break;
        }
        reverse(result.path.begin(), result.path.end());
        return result;
    }

    // merge sort and binary search

    vector<Device> sortedDevices(SortKey key) const {
        vector<Device> list;
        vector<int> ids = sortedIds();
        for (size_t i = 0; i < ids.size(); i++) list.push_back(devices.at(ids[i]));
        vector<Device> tmp(list.size());
        mergeSort(list, tmp, 0, (int)list.size(), key);
        return list;
    }

    // Binary search over the name-sorted device list.
    bool binarySearchName(const string& name, Device& out) const {
        vector<Device> list = sortedDevices(BY_NAME);
        int lo = 0, hi = (int)list.size() - 1;
        while (lo <= hi) {
            int mid = lo + (hi - lo) / 2;
            if (list[mid].name == name) {
                out = list[mid];
                return true;
            }
            if (list[mid].name < name) lo = mid + 1;
            else hi = mid - 1;
        }
        return false;
    }

    // activity log

    vector<string> recentActivity(int count) const {
        vector<string> out;
        stack<string> copy = history;
        while (!copy.empty() && (int)out.size() < count) {
            out.push_back(copy.top());
            copy.pop();
        }
        return out;
    }

    //files

    // File format (one command per line, '#' starts a comment):
    //   DEVICE id name type risk
    //   LINK nameA nameB weight
    //   COMPROMISED name
    bool loadFile(const string& filename, vector<string>& errors) {
        ifstream in(filename.c_str());
        if (!in) {
            errors.push_back("Cannot open file: " + filename);
            return false;
        }

        Network tmp;                                    // build the new network here first
        string line;
        int lineNo = 0;
        while (getline(in, line)) {
            lineNo++;
            vector<string> w = splitWords(line);
            if (w.empty() || w[0][0] == '#') continue; 

            string where = "line " + to_string(lineNo) + ": ";
            string cmd = w[0];

            if (cmd == "DEVICE") {
                if (w.size() < 5 || !isNumber(w[1]) || !isNumber(w[4]))
                    errors.push_back(where + "expected DEVICE id name type risk");
                else if (!tmp.addDevice(atoi(w[1].c_str()), w[2], w[3], atoi(w[4].c_str())))
                    errors.push_back(where + "invalid or duplicate device '" + w[2] + "'");
            } else if (cmd == "LINK") {
                if (w.size() < 4 || !isNumber(w[3])) {
                    errors.push_back(where + "expected LINK nameA nameB weight");
                } else {
                    int x = tmp.findByName(w[1]);
                    int y = tmp.findByName(w[2]);
                    if (x < 0 || y < 0)
                        errors.push_back(where + "link uses an unknown device");
                    else if (!tmp.addConnection(x, y, atoi(w[3].c_str())))
                        errors.push_back(where + "invalid or duplicate link " + w[1] + " - " + w[2]);
                }
            } else if (cmd == "COMPROMISED") {
                int id = (w.size() >= 2) ? tmp.findByName(w[1]) : -1;
                if (id < 0) errors.push_back(where + "COMPROMISED needs a known device name");
                else tmp.devices[id].compromised = true;
            } else if (cmd == "ALERT") {
                if (w.size() < 3 || !isNumber(w[2])) {
                    errors.push_back(where + "expected ALERT name severity message");
                } else {
                    string msg = "";
                    for (size_t i = 3; i < w.size(); i++) {
                        if (i > 3) msg += " ";
                        msg += w[i];
                    }
                    int id = tmp.findByName(w[1]);
                    if (id < 0 || !tmp.submitAlert(id, atoi(w[2].c_str()), msg))
                        errors.push_back(where + "invalid alert for '" + w[1] + "'");
                }
            } else {
                errors.push_back(where + "unknown command '" + cmd + "'");
            }
        }

        if (tmp.devices.empty() && errors.empty())
            errors.push_back("File contains no DEVICE lines");
        if (!errors.empty()) return false;

        // No problems found: replace the current network with the new one.
        devices = tmp.devices;
        nameToId = tmp.nameToId;
        adj = tmp.adj;
        alerts = tmp.alerts;
        nextSeq = tmp.nextSeq;
        while (!undoStack.empty()) undoStack.pop();     // old undo actions no longer apply
        log("Loaded network from " + filename);
        return true;
    }

    bool saveFile(const string& filename) const {
        ofstream out(filename.c_str());
        if (!out) return false;
        out << "# NetDefend network file\n";
        vector<int> ids = sortedIds();
        for (size_t i = 0; i < ids.size(); i++) {
            const Device& d = devices.at(ids[i]);
            out << "DEVICE " << d.id << " " << d.name << " " << d.type << " " << d.risk << "\n";
        }
        for (size_t i = 0; i < ids.size(); i++) {
            int id = ids[i];
            for (const Edge& e : adj.at(id))
                if (id < e.to)                          // write each link once
                    out << "LINK " << nameOf(id) << " " << nameOf(e.to) << " " << e.weight << "\n";
        }
        for (size_t i = 0; i < ids.size(); i++)
            if (devices.at(ids[i]).compromised) out << "COMPROMISED " << nameOf(ids[i]) << "\n";
        vector<Alert> pending = pendingAlertList();
        for (size_t i = 0; i < pending.size(); i++)
            out << "ALERT " << nameOf(pending[i].deviceId) << " " << pending[i].severity
                << " " << pending[i].message << "\n";
        return (bool)out;
    }

    // printing

    void printDevices() const {
        if (devices.empty()) {
            cout << "  (no devices)\n";
            return;
        }
        vector<int> ids = sortedIds();
        for (size_t i = 0; i < ids.size(); i++) {
            const Device& d = devices.at(ids[i]);
            cout << "  [" << d.id << "] " << d.name << " (" << d.type << ")"
                 << "  risk=" << d.risk << (d.compromised ? "  ** COMPROMISED **" : "")
                 << "\n      links: ";
            if (adj.at(d.id).empty()) cout << "none";
            for (const Edge& e : adj.at(d.id))
                cout << nameOf(e.to) << "(w" << e.weight << ") ";
            cout << "\n";
        }
    }

private:
    unordered_map<int, Device> devices;
    unordered_map<string, int> nameToId;
    unordered_map<int, vector<Edge>> adj;
    priority_queue<Alert, vector<Alert>, AlertOrder> alerts;
    stack<string> history;                              // activity log
    stack<UndoAction> undoStack;
    int nextSeq = 0;

    bool usable(int id) const {
        return devices.count(id) && !devices.at(id).compromised;
    }

    vector<int> sortedIds() const {
        vector<int> ids;
        for (const auto& p : devices) ids.push_back(p.first);
        sort(ids.begin(), ids.end());
        return ids;
    }

    void log(const string& msg) { history.push(msg); }

    // "raw" operations change the data but record no log or undo entry
    void rawAddDevice(const Device& d) {
        devices[d.id] = d;
        nameToId[d.name] = d.id;
        adj[d.id];                                      // creates an empty connection list
    }

    void rawRemoveDevice(int id) {
        for (const Edge& e : adj[id]) removeEdgeFromList(adj[e.to], id);
        nameToId.erase(devices[id].name);
        adj.erase(id);
        devices.erase(id);
    }

    bool hasEdge(int a, int b) const {
        if (!adj.count(a)) return false;
        for (const Edge& e : adj.at(a))
            if (e.to == b) return true;
        return false;
    }

    int edgeWeight(int a, int b) const {
        for (const Edge& e : adj.at(a))
            if (e.to == b) return e.weight;
        return 0;
    }

    void rawAddEdge(int a, int b, int w) {
        adj[a].push_back(Edge{b, w});
        adj[b].push_back(Edge{a, w});
    }

    void rawRemoveEdge(int a, int b) {
        removeEdgeFromList(adj[a], b);
        removeEdgeFromList(adj[b], a);
    }

    // Removes pending alerts from the heap. An alert is removed if it belongs to
    // device 'deviceId' (when deviceId != -1) or has sequence number 'seq' (when seq != -1).
    // The removed alerts are added to 'removed'.
    void removeAlerts(int deviceId, int seq, vector<Alert>& removed) {
        vector<Alert> keep;
        while (!alerts.empty()) {
            Alert a = alerts.top();
            alerts.pop();
            bool match = (deviceId != -1 && a.deviceId == deviceId) || (seq != -1 && a.seq == seq);
            if (match) removed.push_back(a);
            else keep.push_back(a);
        }
        for (size_t i = 0; i < keep.size(); i++) alerts.push(keep[i]);
    }
};

// helpers

string pathToString(const Network& net, const vector<int>& path) {
    string s = "";
    for (size_t i = 0; i < path.size(); i++) {
        if (i > 0) s += " -> ";
        s += net.nameOf(path[i]);
    }
    return s;
}

void buildSampleNetwork(Network& net) {
    net.addDevice(1, "Router-Edge", "router", 3);
    net.addDevice(2, "Router-Core", "router", 2);
    net.addDevice(3, "Web-Server", "server", 6);
    net.addDevice(4, "DB-Server", "server", 8);
    net.addDevice(5, "Laptop-Alice", "computer", 5);
    net.addDevice(6, "Laptop-Bob", "computer", 7);
    net.addDevice(7, "Printer-PC", "computer", 4);
    net.addDevice(8, "Backup-Server", "server", 2);

    net.addConnection(1, 2, 2);
    net.addConnection(1, 3, 3);
    net.addConnection(2, 3, 1);
    net.addConnection(2, 4, 2);
    net.addConnection(2, 5, 4);
    net.addConnection(3, 4, 5);
    net.addConnection(5, 6, 3);
    net.addConnection(6, 4, 6);
    net.addConnection(5, 7, 2);
    // Backup-Server is its own segment
}

void printReachability(const Network& net, const string& a, const string& b) {
    int x = net.findByName(a);
    int y = net.findByName(b);
    if (x < 0 || y < 0) {
        cout << "  Unknown device name.\n";
        return;
    }
    cout << "  " << a << " -> " << b << ": "
         << (net.isReachable(x, y) ? "REACHABLE" : "NOT reachable") << "\n";
}

void printLowestRisk(const Network& net, const string& a, const string& b) {
    int x = net.findByName(a);
    int y = net.findByName(b);
    if (x < 0 || y < 0) {
        cout << "  Unknown device name.\n";
        return;
    }
    PathResult r = net.lowestRiskPath(x, y);
    if (!r.found) {
        cout << "  No safe path from " << a << " to " << b << ".\n";
        return;
    }
    cout << "  Lowest-risk path: " << pathToString(net, r.path)
         << "  (total risk " << r.totalRisk << ")\n";
}

void printAlertHandled(const Network& net, const Alert& a) {
    cout << "  Handled alert (severity " << a.severity << ") on "
         << net.nameOf(a.deviceId) << ": " << a.message << "\n";
}

void printSegments(const Network& net) {
    vector<vector<int>> segs = net.segments();
    if (segs.empty()) {
        cout << "  (no devices)\n";
        return;
    }
    for (size_t i = 0; i < segs.size(); i++) {
        cout << "  Segment " << (i + 1) << ": ";
        for (size_t j = 0; j < segs[i].size(); j++) cout << net.nameOf(segs[i][j]) << " ";
        cout << "\n";
    }
}

string sortLabel(SortKey k) {
    if (k == BY_RISK) return "risk (highest first)";
    if (k == BY_NAME) return "name (A-Z)";
    if (k == BY_TYPE) return "type, then id";
    return "id";
}

void printSorted(const Network& net, SortKey key) {
    cout << "  Devices sorted by " << sortLabel(key) << ":\n";
    vector<Device> list = net.sortedDevices(key);
    if (list.empty()) {
        cout << "  (no devices)\n";
        return;
    }
    for (size_t i = 0; i < list.size(); i++) {
        cout << "  " << list[i].name << " (" << list[i].type << ") risk " << list[i].risk
             << (list[i].compromised ? " (COMPROMISED)" : "") << "\n";
    }
}

void printPending(const Network& net) {
    vector<Alert> list = net.pendingAlertList();
    if (list.empty()) {
        cout << "  No pending alerts.\n";
        return;
    }
    for (size_t i = 0; i < list.size(); i++) {
        cout << "  severity " << list[i].severity << " on " << net.nameOf(list[i].deviceId)
             << ": " << list[i].message << "\n";
    }
}

void printLoadErrors(const vector<string>& errors) {
    cout << "  Could not load file; network unchanged:\n";
    for (size_t i = 0; i < errors.size(); i++) cout << "    - " << errors[i] << "\n";
}

// menu

int readInt(const string& prompt, int lo, int hi) {
    int v;
    while (true) {
        cout << prompt;
        if (cin >> v) {
            if (v >= lo && v <= hi) return v;
        } else if (cin.eof()) {
            cout << "\nInput ended. Goodbye.\n";
            exit(0);
        } else {
            cin.clear();
            cin.ignore(numeric_limits<streamsize>::max(), '\n');
        }
        cout << "  Please enter a number from " << lo << " to " << hi << ".\n";
    }
}

string readWord(const string& prompt) {
    string s;
    cout << prompt;
    if (!(cin >> s)) {
        cout << "\nInput ended. Goodbye.\n";
        exit(0);
    }
    return s;
}

string readLine(const string& prompt) {
    string s;
    cout << prompt;
    cin >> ws;                                          // skip new line left from earlier input
    if (!getline(cin, s)) {
        cout << "\nInput ended. Goodbye.\n";
        exit(0);
    }
    return s;
}

string readType() {
    while (true) {
        string t = readWord("Type (computer/server/router): ");
        if (validType(t)) return t;
        cout << "  Type must be computer, server, or router.\n";
    }
}

int askDevice(const Network& net, const string& prompt) {
    int id = net.findByName(readWord(prompt));
    if (id < 0) cout << "  No such device.\n";
    return id;
}

void printMenu() {
    cout << "\n========= NetDefend =========\n"
         << "  1. List devices\n"
         << "  2. Add device\n"
         << "  3. Add connection\n"
         << "  4. Remove device\n"
         << "  5. Remove connection\n"
         << "  6. Check reachability\n"
         << "  7. Find lowest-risk path\n"
         << "  8. Show exposed devices from a device\n"
         << "  9. Submit security alert\n"
         << " 10. Process next alert\n"
         << " 11. View pending alerts\n"
         << " 12. Show network segments\n"
         << " 13. Sorted device report\n"
         << " 14. Search device by name\n"
         << " 15. Restore a compromised device\n"
         << " 16. Recent activity\n"
         << " 17. Undo last action\n"
         << " 18. Load network from file\n"
         << " 19. Save network to file\n"
         << "  0. Quit\n";
}

void runMenu(Network& net) {
    while (true) {
        printMenu();
        int choice = readInt("Choice: ", 0, 19);
        if (choice == 0) break;

        if (choice == 1) {
            net.printDevices();
        } else if (choice == 2) {
            string name = readWord("Name (no spaces): ");
            string type = readType();
            int risk = readInt("Risk (0-10): ", 0, 10);
            if (!net.addDevice(net.nextFreeId(), name, type, risk))
                cout << "  Could not add device (name already used).\n";
        } else if (choice == 3) {
            int a = askDevice(net, "First device: ");
            if (a < 0) continue;
            int b = askDevice(net, "Second device: ");
            if (b < 0) continue;
            int w = readInt("Connection risk (1-10): ", 1, 10);
            if (!net.addConnection(a, b, w))
                cout << "  Could not connect (same device, or already connected).\n";
        } else if (choice == 4) {
            int id = askDevice(net, "Device to remove: ");
            if (id >= 0) net.removeDevice(id);
        } else if (choice == 5) {
            int a = askDevice(net, "First device: ");
            if (a < 0) continue;
            int b = askDevice(net, "Second device: ");
            if (b < 0) continue;
            if (!net.removeConnection(a, b)) cout << "  Those devices are not connected.\n";
        } else if (choice == 6) {
            string a = readWord("From: ");
            string b = readWord("To: ");
            printReachability(net, a, b);
        } else if (choice == 7) {
            string a = readWord("From: ");
            string b = readWord("To: ");
            printLowestRisk(net, a, b);
        } else if (choice == 8) {
            int id = askDevice(net, "Starting device: ");
            if (id < 0) continue;
            cout << "  Exposed (breadth-first order): ";
            vector<int> exposed = net.exposedFrom(id);
            for (size_t i = 0; i < exposed.size(); i++) cout << net.nameOf(exposed[i]) << " ";
            cout << "\n";
        } else if (choice == 9) {
            int id = askDevice(net, "Device: ");
            if (id < 0) continue;
            int sev = readInt("Severity (1-10): ", 1, 10);
            string msg = readLine("Message: ");
            net.submitAlert(id, sev, msg);
        } else if (choice == 10) {
            Alert a;
            if (net.processNextAlert(a)) printAlertHandled(net, a);
            else cout << "  No pending alerts.\n";
        } else if (choice == 11) {
            printPending(net);
        } else if (choice == 12) {
            printSegments(net);
        } else if (choice == 13) {
            int k = readInt("Sort by: 1) risk  2) name  3) type  4) id : ", 1, 4);
            if (k == 1) printSorted(net, BY_RISK);
            else if (k == 2) printSorted(net, BY_NAME);
            else if (k == 3) printSorted(net, BY_TYPE);
            else printSorted(net, BY_ID);
        } else if (choice == 14) {
            Device d;
            string name = readWord("Device name: ");
            if (net.binarySearchName(name, d))
                cout << "  Found [" << d.id << "] " << d.name << " (" << d.type << ") risk "
                     << d.risk << (d.compromised ? " COMPROMISED" : "") << "\n";
            else
                cout << "  No device named " << name << ".\n";
        } else if (choice == 15) {
            int id = askDevice(net, "Device to restore: ");
            if (id >= 0 && !net.restoreDevice(id)) cout << "  That device is not compromised.\n";
        } else if (choice == 16) {
            vector<string> recent = net.recentActivity(10);
            if (recent.empty()) cout << "  No activity yet.\n";
            for (size_t i = 0; i < recent.size(); i++) cout << "  - " << recent[i] << "\n";
        } else if (choice == 17) {
            string what;
            if (net.undoLast(what)) cout << "  Undid: " << what << "\n";
            else cout << "  Nothing to undo.\n";
        } else if (choice == 18) {
            string file = readWord("File name: ");
            vector<string> errors;
            if (net.loadFile(file, errors))
                cout << "  Loaded " << net.deviceCount() << " devices and "
                     << net.connectionCount() << " connections.\n";
            else
                printLoadErrors(errors);
        } else if (choice == 19) {
            string file = readWord("File name: ");
            if (net.saveFile(file)) cout << "  Saved to " << file << "\n";
            else cout << "  Could not write " << file << ".\n";
        }
    }
    cout << "Goodbye.\n";
}

void printUsage() {
    cout << "Usage:\n"
         << "  netdefend                 interactive menu with the sample network\n"
         << "  netdefend --load FILE     interactive menu, starting from a network file\n";
}

int main(int argc, char* argv[]) {
    string mode = "";
    if (argc > 1) mode = argv[1];

    if (mode == "--load" && argc > 2) {
        Network net;
        vector<string> errors;
        if (!net.loadFile(argv[2], errors)) {
            printLoadErrors(errors);
            return 1;
        }
        runMenu(net);
    } else if (mode == "") {
        Network net;
        buildSampleNetwork(net);
        runMenu(net);
    } else {
        printUsage();
        if (mode == "--help") return 0;
        return 1;
    }
    return 0;
}