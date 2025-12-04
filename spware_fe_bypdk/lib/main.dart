import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:system_info2/system_info2.dart';
import 'package:watcher/watcher.dart';

void main() {
  runApp(MyApp());
}

class MyApp extends StatelessWidget {
  final String appName = 'Spyware Detection';
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: appName,
      theme: ThemeData(
        primarySwatch: Colors.blue,
        visualDensity: VisualDensity.adaptivePlatformDensity,
      ),
      home: FileScannerScreen(appName: appName),
    );
  }
}

class FileScannerScreen extends StatefulWidget {
  final String appName;
  const FileScannerScreen({Key? key, required this.appName}) : super(key: key);

  @override
  _FileScannerScreenState createState() => _FileScannerScreenState();
}

class _FileScannerScreenState extends State<FileScannerScreen> {
  String selectedDirectory = '';
  List<FileScanResult> scanResults = [];
  String osInfo = '';
  String ramInfo = 'Loading...';
  int cpuCores = 0;
  Timer? _systemTimer;
  DirectoryWatcher? _directoryWatcher;
  StreamSubscription<WatchEvent>? _watcherSubscription;

  @override
  void initState() {
    super.initState();
    
    osInfo = '${Platform.operatingSystem} ${Platform.operatingSystemVersion}';
    cpuCores = SysInfo.processors.length;
    
    _updateRamInfo();
    _systemTimer = Timer.periodic(Duration(seconds: 5), (_) => _updateRamInfo());
  }

  @override
  void dispose() {
    _systemTimer?.cancel();
    _watcherSubscription?.cancel();
    super.dispose();
  }

  void _updateRamInfo() {
    int totalRamMB = (SysInfo.getTotalPhysicalMemory() / (1024 * 1024)).round();
    int freeRamMB = (SysInfo.getFreePhysicalMemory() / (1024 * 1024)).round();
    int usedRamMB = totalRamMB - freeRamMB;
    double usagePercent = totalRamMB > 0 ? (usedRamMB / totalRamMB) * 100 : 0.0;
    setState(() {
      ramInfo = 'Total: $totalRamMB MB, Used: $usedRamMB MB, Free: $freeRamMB MB (${usagePercent.toStringAsFixed(2)}%)';
    });
  }

  
  Future<void> pickDirectory() async {
    String? directoryPath = await FilePicker.platform.getDirectoryPath();
    if (directoryPath != null) {
      setState(() {
        selectedDirectory = directoryPath;
        scanResults.clear();
      });
      
      _startWatching(directoryPath);
    }
  }

  
  void _startWatching(String path) {
    
    _watcherSubscription?.cancel();
    _directoryWatcher = DirectoryWatcher(path);
    _watcherSubscription = _directoryWatcher!.events.listen((WatchEvent event) {
      print('Change detected: ${event.type} ${event.path}');
      
      
      scanFiles();
    });
  }

  
  Future<bool> isFileMalicious(File file) async {
    String fileName = file.uri.pathSegments.last.toLowerCase();

    if (fileName.contains('virus') || fileName.contains('malware')|| fileName.contains('trojan')|| fileName.contains('spyware')|| fileName.contains('ransomware')|| fileName.contains('mal')|| fileName.contains('vir')|| fileName.contains('worm')|| fileName.contains('adware')|| fileName.contains('keylogger')|| fileName.contains('rootkit')|| fileName.contains('exploit')|| fileName.contains('spy')|| fileName.contains('ladsgb')) {
      return true;
    }
    
    return false;
  }

  
  Future<void> scanFiles() async {
    if (selectedDirectory.isEmpty) return;
    Directory dir = Directory(selectedDirectory);
    List<FileScanResult> results = [];
    
    String quarantineDirPath = '$selectedDirectory${Platform.pathSeparator}quarantine';
    Directory quarantineDir = Directory(quarantineDirPath);
    if (!(await quarantineDir.exists())) {
      await quarantineDir.create(recursive: true);
    }

    try {
      await for (FileSystemEntity entity in dir.list(recursive: true, followLinks: false)) {
        if (entity is File) {
          String fileName = entity.uri.pathSegments.last;
          int fileSize = await entity.length();
          bool isMalicious = await isFileMalicious(entity);
          String status = "Clean";
          String originalPath = entity.path;
          if (isMalicious) {
            
            String newPath = '$quarantineDirPath${Platform.pathSeparator}$fileName';
            try {
              await entity.rename(newPath);
              status = "Quarantined";
              originalPath = newPath; 
            } catch (e) {
              status = "Error quarantining: $e";
            }
          }
          results.add(FileScanResult(
            fileName: fileName,
            filePath: originalPath,
            fileSize: fileSize,
            status: status,
          ));
        }
      }
    } catch (e) {
      print("Error scanning files: $e");
    }

    setState(() {
      scanResults = results;
    });
  }

  
  Future<void> deleteFile(FileScanResult result) async {
    try {
      File file = File(result.filePath);
      await file.delete();
      setState(() {
        result.status = "Deleted";
      });
    } catch (e) {
      setState(() {
        result.status = "Error deleting: $e";
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text(widget.appName),
      ),
      body: Padding(
        padding: const EdgeInsets.all(16.0),
        child: Column(
          children: [
            
            Card(
              child: ListTile(
                title: Text("OS Information"),
                subtitle: Text(osInfo),
              ),
            ),
            Card(
              child: ListTile(
                title: Text("CPU Cores"),
                subtitle: Text(cpuCores.toString()),
              ),
            ),
            Card(
              child: ListTile(
                title: Text("RAM Information"),
                subtitle: Text(ramInfo),
              ),
            ),
            SizedBox(height: 16),
            
            Row(
              children: [
                Expanded(
                  child: Text(
                    selectedDirectory.isEmpty
                        ? "No directory selected"
                        : selectedDirectory,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                ElevatedButton(
                  onPressed: pickDirectory,
                  child: Text("Select Directory"),
                ),
              ],
            ),
            SizedBox(height: 16),
            
            ElevatedButton(
              onPressed: scanFiles,
              child: Text("Start Scan"),
            ),
            SizedBox(height: 16),
            
            Expanded(
              child: scanResults.isEmpty
                  ? Center(child: Text("No scan results"))
                  : ListView.builder(
                      itemCount: scanResults.length,
                      itemBuilder: (context, index) {
                        final result = scanResults[index];
                        return Card(
                          margin: EdgeInsets.symmetric(vertical: 4),
                          child: ListTile(
                            title: Text(result.fileName,
                                style: TextStyle(fontWeight: FontWeight.bold)),
                            subtitle: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text("Path: ${result.filePath}"),
                                Text("Size: ${result.fileSize} bytes"),
                                Text("Status: ${result.status}"),
                              ],
                            ),
                            trailing: result.status == "Quarantined"
                                ? IconButton(
                                    icon: Icon(Icons.delete),
                                    onPressed: () => deleteFile(result),
                                  )
                                : null,
                          ),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
    );
  }
}

class FileScanResult {
  String fileName;
  String filePath;
  int fileSize;
  String status;
  FileScanResult({
    required this.fileName,
    required this.filePath,
    required this.fileSize,
    required this.status,
  });
}
