// A package is a named group of Java classes. This one groups the app's services.
package com.example.spring_security_demo.service;

// Imports let us use short type names. Java provides StandardCharsets for text encodings.
import java.nio.charset.StandardCharsets;

// Spring provides annotations (labels marked with @ that Spring reads) and mail tools.
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;

// Jakarta Mail defines the message type and the exception used when preparing a message fails.
// MIME (Multipurpose Internet Mail Extensions) describes email content, including attachments
// and HTML (HyperText Markup Language), which uses tags to structure and format the message.
import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;

// When Spring scans the app's packages, @Service marks this class as a bean,
// an object that Spring creates and makes available to other parts of the app.
@Service
public class EmailService {

    // These fields store the mail sender and the From address so every call can reuse them.
    // private limits direct access to this class. final means each field is assigned once.
    private final JavaMailSender javaMailSender;
    private final String fromAddress;

    // A constructor runs when an object is created. Spring uses this class's only constructor
    // and passes in the sender. In @Value, ${...} tells Spring to look up a configuration setting.
    // Supplying what the class needs this way is called dependency injection.
    // Spring Boot normally configures the sender from the spring.mail settings. This service
    // uses spring.mail.username as its From address. If Spring cannot supply a required value
    // or the sender, it fails to create this service at startup.
    public EmailService(JavaMailSender javaMailSender, @Value("${spring.mail.username}") String fromAddress) {
        // this refers to the object being created. Each line copies a parameter into its field.
        this.javaMailSender = javaMailSender;
        this.fromAddress = fromAddress;
    }

    // The caller supplies the recipient address, subject line, and HTML body of the email.
    // void means the method returns no value. MessagingException is a checked exception,
    // so Java requires callers to catch it or declare that they can pass it on.
    public void sendVerificationEmail(String to, String subject, String htmlBody) throws MessagingException {

        // Create a fresh, empty email using the sender's mail settings. Sending happens later.
        MimeMessage message = javaMailSender.createMimeMessage();

        // The helper fills in the same message. false skips multipart setup, which is used
        // for separate parts like attachments. UTF-8 turns characters into bytes and supports
        // text such as accented letters. name() gives the helper the encoding name it expects.
        MimeMessageHelper helper = new MimeMessageHelper(message, false, StandardCharsets.UTF_8.name());
        
        // Fill in the From address, the main recipient, and the subject shown in the inbox.
        helper.setFrom(fromAddress);
        helper.setTo(to);
        helper.setSubject(subject);
      
        // true labels the body as HTML so the recipient's email app can display the formatting.
        // This call supplies one body, so there is no separate plain-text version.
        helper.setText(htmlBody, true);
      
        // If message preparation fails, for example because an address cannot be parsed,
        // Java leaves the method as soon as the exception is thrown and skips send.
        // Otherwise, the sender submits the message to the configured SMTP mail server. SMTP
        // (Simple Mail Transfer Protocol) is how mail is handed off to a server. A successful
        // call returns normally after submission. Delivery to the inbox happens separately.
        // A sending failure can throw Spring's unchecked MailException. Callers can catch it,
        // but Java does not require them to catch or declare it.
        javaMailSender.send(message);
    }

}
