package com.bastion;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.select.Elements;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * Bastion Keyfall (Java Edition)
 * Optimized for streaming heavy workloads.
 */
public class KeyfallInspect extends JFrame {

    // --- SESSION CACHE (Fixes Argon2 Reuse) ---
    private CryptoService.Keys cachedKeys;
    private char[] cachedPassphrase;

    // --- RECEIVER (INSPECT) COMPONENTS ---
    private JTextField inspectUrlField;
    private JPasswordField inspectPassField;
    private JButton inspectBtn;
    private JLabel inspectStatusLabel;
    private JPanel artifactsContainer;
    
    // --- GENERATOR (FORGE) COMPONENTS ---
    private JTextField forgeFileField;
    private File selectedFileToForge;
    private JPasswordField forgePassField;
    private JSlider decoySlider;
    private JButton forgeBtn;
    private JTextArea embedCodeArea;
    private JButton saveZipBtn;
    private File generatedZipFile; // Use File instead of byte[] to save RAM
    private JLabel forgeStatusLabel;

    public KeyfallInspect() {
        setTitle("Bastion Keyfall");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(700, 800);
        setLocationRelativeTo(null);
        
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {}

        initComponents();
    }

    private void initComponents() {
        JTabbedPane tabbedPane = new JTabbedPane();
        tabbedPane.setFont(new Font("SansSerif", Font.BOLD, 14));

        JPanel inspectPanel = createInspectPanel();
        JPanel forgePanel = createForgePanel();

        tabbedPane.addTab("Receiver (Inspect)", inspectPanel);
        tabbedPane.addTab("Generator (Forge)", forgePanel);

        add(tabbedPane);
    }

    // --- INSPECT PANEL (RECEIVER) ---

    private JPanel createInspectPanel() {
        JPanel mainPanel = new JPanel();
        mainPanel.setLayout(new BoxLayout(mainPanel, BoxLayout.Y_AXIS));
        mainPanel.setBorder(new EmptyBorder(20, 20, 20, 20));

        // Header
        JLabel header = new JLabel("Receiver: Decrypt & Verify");
        header.setFont(new Font("SansSerif", Font.BOLD, 16));
        header.setAlignmentX(Component.LEFT_ALIGNMENT);
        mainPanel.add(header);
        mainPanel.add(Box.createVerticalStrut(15));

        // Source Input
        JPanel sourcePanel = new JPanel(new BorderLayout(10, 5));
        sourcePanel.setBorder(new TitledBorder("Source URL / File"));
        sourcePanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        sourcePanel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 70));
        
        inspectUrlField = new JTextField("https://");
        JButton fileBtn = new JButton("...");
        fileBtn.addActionListener(e -> chooseInspectFile());
        
        sourcePanel.add(inspectUrlField, BorderLayout.CENTER);
        sourcePanel.add(fileBtn, BorderLayout.EAST);
        mainPanel.add(sourcePanel);
        mainPanel.add(Box.createVerticalStrut(15));

        // Passphrase
        JPanel passPanel = new JPanel(new BorderLayout(10, 5));
        passPanel.setBorder(new TitledBorder("Passphrase"));
        passPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        passPanel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 70));
        
        inspectPassField = new JPasswordField();
        passPanel.add(inspectPassField, BorderLayout.CENTER);
        mainPanel.add(passPanel);
        mainPanel.add(Box.createVerticalStrut(20));

        // Action
        inspectBtn = new JButton("INSPECT ARTIFACTS");
        inspectBtn.setFont(new Font("SansSerif", Font.BOLD, 14));
        inspectBtn.setAlignmentX(Component.LEFT_ALIGNMENT);
        inspectBtn.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        inspectBtn.addActionListener(e -> performInspection());
        mainPanel.add(inspectBtn);
        mainPanel.add(Box.createVerticalStrut(10));

        // Status
        inspectStatusLabel = new JLabel("Status: Idle");
        inspectStatusLabel.setForeground(Color.DARK_GRAY);
        inspectStatusLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        mainPanel.add(inspectStatusLabel);
        mainPanel.add(Box.createVerticalStrut(20));

        // Results
        JLabel resultsHeader = new JLabel("Recognized Artifacts");
        resultsHeader.setAlignmentX(Component.LEFT_ALIGNMENT);
        mainPanel.add(resultsHeader);
        mainPanel.add(Box.createVerticalStrut(5));

        artifactsContainer = new JPanel();
        artifactsContainer.setLayout(new BoxLayout(artifactsContainer, BoxLayout.Y_AXIS));
        
        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(artifactsContainer, BorderLayout.NORTH);
        
        JScrollPane scrollPane = new JScrollPane(wrapper);
        scrollPane.setAlignmentX(Component.LEFT_ALIGNMENT);
        scrollPane.setBorder(BorderFactory.createLineBorder(Color.LIGHT_GRAY));
        mainPanel.add(scrollPane);

        return mainPanel;
    }

    // --- FORGE PANEL (GENERATOR) ---

    private JPanel createForgePanel() {
        JPanel mainPanel = new JPanel();
        mainPanel.setLayout(new BoxLayout(mainPanel, BoxLayout.Y_AXIS));
        mainPanel.setBorder(new EmptyBorder(20, 20, 20, 20));

        // Header
        JLabel header = new JLabel("Generator: Encrypt & Obfuscate");
        header.setFont(new Font("SansSerif", Font.BOLD, 16));
        header.setAlignmentX(Component.LEFT_ALIGNMENT);
        mainPanel.add(header);
        mainPanel.add(Box.createVerticalStrut(15));

        // File Selection
        JPanel filePanel = new JPanel(new BorderLayout(10, 5));
        filePanel.setBorder(new TitledBorder("Input File"));
        filePanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        filePanel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 70));
        
        forgeFileField = new JTextField();
        forgeFileField.setEditable(false);
        JButton selectBtn = new JButton("Select File...");
        selectBtn.addActionListener(e -> chooseForgeFile());
        
        filePanel.add(forgeFileField, BorderLayout.CENTER);
        filePanel.add(selectBtn, BorderLayout.EAST);
        mainPanel.add(filePanel);
        mainPanel.add(Box.createVerticalStrut(15));

        // Passphrase
        JPanel passPanel = new JPanel(new BorderLayout(10, 5));
        passPanel.setBorder(new TitledBorder("Secure Passphrase"));
        passPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        passPanel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 70));
        
        forgePassField = new JPasswordField();
        passPanel.add(forgePassField, BorderLayout.CENTER);
        mainPanel.add(passPanel);
        mainPanel.add(Box.createVerticalStrut(15));

        // Decoys
        JPanel decoyPanel = new JPanel(new BorderLayout());
        decoyPanel.setBorder(new TitledBorder("Privacy Level (Decoys)"));
        decoyPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        decoyPanel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 80));
        
        decoySlider = new JSlider(0, 5, 2);
        decoySlider.setMajorTickSpacing(1);
        decoySlider.setPaintTicks(true);
        decoySlider.setPaintLabels(true);
        decoyPanel.add(decoySlider, BorderLayout.CENTER);
        mainPanel.add(decoyPanel);
        mainPanel.add(Box.createVerticalStrut(20));

        // Action
        forgeBtn = new JButton("GENERATE ARTIFACTS");
        forgeBtn.setFont(new Font("SansSerif", Font.BOLD, 14));
        forgeBtn.setAlignmentX(Component.LEFT_ALIGNMENT);
        forgeBtn.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        forgeBtn.addActionListener(e -> performForge());
        mainPanel.add(forgeBtn);
        mainPanel.add(Box.createVerticalStrut(10));

        forgeStatusLabel = new JLabel("Status: Ready");
        forgeStatusLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        mainPanel.add(forgeStatusLabel);
        mainPanel.add(Box.createVerticalStrut(20));

        // Output Area
        JPanel outputPanel = new JPanel(new BorderLayout(0, 10));
        outputPanel.setBorder(new TitledBorder("Output (BES-005 Embed Module)"));
        outputPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        
        embedCodeArea = new JTextArea(8, 40);
        embedCodeArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        embedCodeArea.setEditable(false);
        outputPanel.add(new JScrollPane(embedCodeArea), BorderLayout.CENTER);

        // Save Button
        saveZipBtn = new JButton("Save .keyfall (Zip)");
        saveZipBtn.setEnabled(false);
        saveZipBtn.addActionListener(e -> saveGeneratedZip());
        outputPanel.add(saveZipBtn, BorderLayout.SOUTH);

        mainPanel.add(outputPanel);

        return mainPanel;
    }

    // --- ACTIONS ---

    private void chooseInspectFile() {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            inspectUrlField.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    private void chooseForgeFile() {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            selectedFileToForge = chooser.getSelectedFile();
            forgeFileField.setText(selectedFileToForge.getAbsolutePath());
        }
    }

    private void performInspection() {
        String source = inspectUrlField.getText().trim();
        char[] pass = inspectPassField.getPassword();

        if (source.isEmpty() || pass.length == 0) {
            JOptionPane.showMessageDialog(this, "Source and Passphrase required.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        setInspectUIEnabled(false);
        artifactsContainer.removeAll();
        artifactsContainer.revalidate();
        artifactsContainer.repaint();
        inspectStatusLabel.setText("Status: Ingesting...");
        inspectStatusLabel.setForeground(Color.DARK_GRAY);
        
        new InspectionWorker(source, pass).execute();
    }

    private void performForge() {
        if (selectedFileToForge == null || !selectedFileToForge.exists()) {
            JOptionPane.showMessageDialog(this, "Please select a valid file.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }
        char[] pass = forgePassField.getPassword();
        if (pass.length == 0) {
            JOptionPane.showMessageDialog(this, "Passphrase is required.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        setForgeUIEnabled(false);
        embedCodeArea.setText("");
        saveZipBtn.setEnabled(false);
        generatedZipFile = null;
        forgeStatusLabel.setText("Status: Initializing...");
        
        // Check Cache for Argon2 optimization
        if (cachedKeys != null && Arrays.equals(cachedPassphrase, pass)) {
            // Re-use keys
        } else {
            // Invalidate cache if password changed
            cachedKeys = null;
            cachedPassphrase = pass.clone();
        }
        
        new ForgeWorker(selectedFileToForge, pass, decoySlider.getValue()).execute();
    }

    private void saveGeneratedZip() {
        if (generatedZipFile == null || !generatedZipFile.exists()) return;
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("artifacts.keyfall"));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                Files.copy(generatedZipFile.toPath(), chooser.getSelectedFile().toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                JOptionPane.showMessageDialog(this, "Saved successfully.");
            } catch (Exception e) {
                JOptionPane.showMessageDialog(this, "Error saving: " + e.getMessage());
            }
        }
    }

    private void setInspectUIEnabled(boolean enabled) {
        inspectUrlField.setEnabled(enabled);
        inspectPassField.setEnabled(enabled);
        inspectBtn.setEnabled(enabled);
    }

    private void setForgeUIEnabled(boolean enabled) {
        forgeBtn.setEnabled(enabled);
        decoySlider.setEnabled(enabled);
        forgePassField.setEnabled(enabled);
    }

    private void addArtifactRow(CryptoService.RecognizedArtifact artifact) {
        JPanel row = new JPanel(new BorderLayout(10, 0));
        row.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(0, 0, 1, 0, new Color(230, 230, 230)),
            BorderFactory.createEmptyBorder(10, 10, 10, 10)
        ));
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 60));

        String sizeStr = String.format("%.2f KB", artifact.data.length / 1024.0);
        String trustLabel = artifact.trustStatus.equals("verified") ? "(Verified)" : "(Unverified)";
        
        JLabel infoLabel = new JLabel("<html><b>" + artifact.filename + "</b> <span style='color:#666'>(" + sizeStr + ")</span> <span style='color:" + (artifact.trustStatus.equals("verified") ? "green" : "gray") + "'>" + trustLabel + "</span></html>");
        row.add(infoLabel, BorderLayout.CENTER);

        JPanel btnPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 0));
        
        JButton detailsBtn = new JButton("Details");
        detailsBtn.setFont(new Font("SansSerif", Font.PLAIN, 11));
        detailsBtn.addActionListener(e -> showDetails(artifact));
        
        JButton saveBtn = new JButton("Save As...");
        saveBtn.setFont(new Font("SansSerif", Font.BOLD, 11));
        saveBtn.addActionListener(e -> saveArtifact(artifact));

        btnPanel.add(detailsBtn);
        btnPanel.add(saveBtn);
        row.add(btnPanel, BorderLayout.EAST);

        artifactsContainer.add(row);
        artifactsContainer.revalidate();
        artifactsContainer.repaint();
    }

    private void showDetails(CryptoService.RecognizedArtifact artifact) {
        StringBuilder sb = new StringBuilder();
        sb.append("Filename: ").append(artifact.filename).append("\n");
        sb.append("Size: ").append(artifact.data.length).append(" bytes\n");
        sb.append("Trust Status: ").append(artifact.trustStatus).append("\n");
        JOptionPane.showMessageDialog(this, sb.toString(), "Artifact Details", JOptionPane.INFORMATION_MESSAGE);
    }

    private void saveArtifact(CryptoService.RecognizedArtifact artifact) {
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File(artifact.filename));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try (FileOutputStream fos = new FileOutputStream(chooser.getSelectedFile())) {
                fos.write(artifact.data);
                fos.close();
                JOptionPane.showMessageDialog(this, "File saved successfully.");
            } catch (Exception e) {
                JOptionPane.showMessageDialog(this, "Error saving file: " + e.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    // --- WORKERS ---

    class ForgeWorker extends SwingWorker<String, String> {
        private final File file;
        private final char[] passphrase;
        private final int decoyCount;

        public ForgeWorker(File file, char[] passphrase, int decoyCount) {
            this.file = file;
            this.passphrase = passphrase;
            this.decoyCount = decoyCount;
        }

        @Override
        protected String doInBackground() throws Exception {
            // 1. Key Derivation (Cached)
            CryptoService.Keys keys;
            if (cachedKeys != null) {
                keys = cachedKeys;
            } else {
                publish("Deriving keys (Argon2id)...");
                byte[] rootKey = CryptoService.deriveRootKey(passphrase);
                keys = CryptoService.deriveSubKeys(rootKey);
                cachedKeys = keys;
            }

            // 2. Prepare Streaming Output (Fixes Memory Bottleneck)
            generatedZipFile = File.createTempFile("bastion_forge_", ".zip");
            generatedZipFile.deleteOnExit();

            // 3. Setup Parallel Decoy Generation
            // Using passed keys for deterministic noise generation
            final CryptoService.Keys finalKeys = keys;
            ExecutorService decoyExecutor = Executors.newFixedThreadPool(Runtime.getRuntime().availableProcessors());
            List<Future<byte[]>> decoyFutures = new ArrayList<>();
            for (int i = 0; i < decoyCount; i++) {
                decoyFutures.add(decoyExecutor.submit(() -> CryptoService.forgeDecoy(finalKeys)));
            }

            // 4. Stream Processing
            try (FileOutputStream fos = new FileOutputStream(generatedZipFile);
                 ZipOutputStream zos = new ZipOutputStream(new BufferedOutputStream(fos))) {
                
                zos.setLevel(0); // STORE only, no compression for high-entropy data

                long fileSize = file.length();
                long maxPayload = CryptoService.calculateMaxPayloadPerEnvelope();
                int totalParts = CryptoService.calculateTotalParts(fileSize);
                String streamId = UUID.randomUUID().toString();
                
                // Embed Code Builder (Limit size to prevent OOM on GUI)
                StringBuilder htmlBuilder = new StringBuilder();
                boolean skipEmbed = fileSize > 50 * 1024 * 1024; // 50MB limit for text preview
                
                if (!skipEmbed) {
                    htmlBuilder.append("<!-- Bastion Keyfall Artifacts (BES-005) -->\n");
                    htmlBuilder.append("<div id=\"bastion-container\" style=\"display:none;\">\n");
                } else {
                    htmlBuilder.append("<!-- File too large for embed preview. Use binary .keyfall zip. -->");
                }

                // Process Real Parts
                try (InputStream fis = new BufferedInputStream(new FileInputStream(file))) {
                    byte[] buffer = new byte[(int) maxPayload];
                    int bytesRead;
                    int partIndex = 0;
                    
                    while ((bytesRead = fis.read(buffer)) != -1) {
                        publish("Encrypting part " + (partIndex + 1) + "/" + totalParts + "...");
                        
                        // Handle last chunk sizing
                        byte[] chunk = bytesRead == buffer.length ? buffer : Arrays.copyOf(buffer, bytesRead);
                        
                        // Using cached keys for speed
                        CryptoService.GeneratedEnvelope env = CryptoService.createSingleEnvelope(
                                chunk, partIndex, totalParts, fileSize, streamId, file.getName(), keys
                        );

                        // Write to Zip immediately
                        byte[] rnd = new byte[4];
                        new java.security.SecureRandom().nextBytes(rnd);
                        String name = "data_" + bytesToHex(rnd) + ".bin";
                        
                        ZipEntry entry = new ZipEntry(name);
                        zos.putNextEntry(entry);
                        zos.write(env.data);
                        zos.closeEntry();
                        
                        if (!skipEmbed) {
                            String b64 = Base64.getEncoder().encodeToString(env.data);
                            htmlBuilder.append("  <kf data-v=\"1\">").append(b64).append("</kf>\n");
                        }
                        
                        partIndex++;
                    }
                }

                // Write Decoys (As they complete)
                for (int i = 0; i < decoyFutures.size(); i++) {
                    publish("Injecting decoy " + (i + 1) + "...");
                    byte[] decoyData = decoyFutures.get(i).get(); // Blocking wait if not ready
                    
                    byte[] rnd = new byte[4];
                    new java.security.SecureRandom().nextBytes(rnd);
                    String name = "data_" + bytesToHex(rnd) + ".bin";
                    
                    ZipEntry entry = new ZipEntry(name);
                    zos.putNextEntry(entry);
                    zos.write(decoyData);
                    zos.closeEntry();

                    if (!skipEmbed) {
                        String b64 = Base64.getEncoder().encodeToString(decoyData);
                        htmlBuilder.append("  <kf data-v=\"1\">").append(b64).append("</kf>\n");
                    }
                }
                
                if (!skipEmbed) {
                    htmlBuilder.append("</div>");
                }

                decoyExecutor.shutdown();
                return htmlBuilder.toString();
            }
        }
        
        @Override
        protected void process(List<String> chunks) {
            if (!chunks.isEmpty()) forgeStatusLabel.setText("Status: " + chunks.get(chunks.size() - 1));
        }

        @Override
        protected void done() {
            setForgeUIEnabled(true);
            try {
                String code = get();
                embedCodeArea.setText(code);
                embedCodeArea.setCaretPosition(0);
                saveZipBtn.setEnabled(true);
                forgeStatusLabel.setText("Status: Success. Artifacts Generated.");
            } catch (Exception e) {
                e.printStackTrace();
                forgeStatusLabel.setText("Status: Error");
                JOptionPane.showMessageDialog(KeyfallInspect.this, "Generation Failed: " + e.getMessage());
            }
        }
        
        private String bytesToHex(byte[] bytes) {
            StringBuilder sb = new StringBuilder();
            for (byte b : bytes) sb.append(String.format("%02x", b));
            return sb.toString();
        }
    }

    class InspectionWorker extends SwingWorker<List<CryptoService.RecognizedArtifact>, String> {
        private final String source;
        private final char[] passphrase;

        public InspectionWorker(String source, char[] passphrase) {
            this.source = source;
            this.passphrase = passphrase;
        }

        @Override
        protected List<CryptoService.RecognizedArtifact> doInBackground() throws Exception {
            publish("Fetching data...");
            byte[] rawData = fetch(source);
            
            publish("Normalizing " + (rawData.length / 1024) + "KB...");
            List<byte[]> candidates = normalize(rawData);
            
            publish("Deriving keys...");
            byte[] rootKey = CryptoService.deriveRootKey(passphrase);
            CryptoService.Keys keys = CryptoService.deriveSubKeys(rootKey);

            publish("Scanning " + candidates.size() + " candidates...");
            List<CryptoService.RecognizedArtifact> results = new ArrayList<>();
            
            for (byte[] buffer : candidates) {
                CryptoService.RecognizedArtifact artifact = CryptoService.inspectEnvelope(buffer, keys);
                if (artifact != null) {
                    results.add(artifact);
                }
            }
            return results;
        }

        private byte[] fetch(String source) throws Exception {
            if (source.startsWith("http://") || source.startsWith("https://")) {
                URL url = new URL(source);
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("GET");
                conn.setInstanceFollowRedirects(true);
                try (InputStream in = conn.getInputStream()) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] buffer = new byte[8192];
                    int n;
                    while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
                    return out.toByteArray();
                }
            } else {
                File f = new File(source);
                if (!f.exists()) throw new Exception("File not found");
                return Files.readAllBytes(f.toPath());
            }
        }

        private List<byte[]> normalize(byte[] data) {
            List<byte[]> blobs = new ArrayList<>();
            // A. ZIP
            if (data.length > 4 && data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04) {
                try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(data))) {
                    ZipEntry entry;
                    while ((entry = zis.getNextEntry()) != null) {
                        if (entry.isDirectory()) continue;
                        ByteArrayOutputStream baos = new ByteArrayOutputStream();
                        byte[] buffer = new byte[4096];
                        int len;
                        while ((len = zis.read(buffer)) > 0) baos.write(buffer, 0, len);
                        blobs.add(baos.toByteArray());
                    }
                    return blobs;
                } catch (Exception ignored) {}
            }
            // B. HTML
            String content = new String(data, StandardCharsets.UTF_8).trim();
            if (content.startsWith("<")) {
                try {
                    Document doc = Jsoup.parse(content);
                    Elements kfTags = doc.select("kf");
                    if (!kfTags.isEmpty()) {
                        for (var tag : kfTags) {
                            try {
                                blobs.add(Base64.getDecoder().decode(tag.text().trim()));
                            } catch (Exception ignored) {}
                        }
                        return blobs;
                    }
                } catch (Exception ignored) {}
            }
            // C. FALLBACK
            blobs.add(data);
            return blobs;
        }

        @Override
        protected void process(List<String> chunks) {
            if (!chunks.isEmpty()) inspectStatusLabel.setText("Status: " + chunks.get(chunks.size() - 1));
        }

        @Override
        protected void done() {
            setInspectUIEnabled(true);
            try {
                List<CryptoService.RecognizedArtifact> found = get();
                if (found.isEmpty()) {
                    inspectStatusLabel.setText("Status: No recognizable artifacts found");
                    inspectStatusLabel.setForeground(Color.DARK_GRAY);
                } else {
                    inspectStatusLabel.setText("Status: Found " + found.size() + " artifact(s).");
                    inspectStatusLabel.setForeground(new Color(0, 100, 0));
                    for (CryptoService.RecognizedArtifact a : found) addArtifactRow(a);
                }
            } catch (Exception e) {
                inspectStatusLabel.setText("Status: Error");
                JOptionPane.showMessageDialog(KeyfallInspect.this, "Technical Error: " + e.getMessage());
            }
        }
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            new KeyfallInspect().setVisible(true);
        });
    }
}
