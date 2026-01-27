import React, { useState } from 'react'
import { Card, Row, Col, Typography, Space, Tag, Button, Statistic, Modal, Image } from 'antd'
import {
  TrophyOutlined,
  CheckCircleOutlined,
  SafetyCertificateOutlined,
  GlobalOutlined,
  FileTextOutlined,
  RocketOutlined,
  MailOutlined,
  TeamOutlined,
  LinkOutlined,
  GithubOutlined,
  DatabaseOutlined
} from '@ant-design/icons'
import './About.css'

const { Title, Paragraph, Text } = Typography

// Import letter images
import letter1 from '../letters/letter_1.png'
import letter2 from '../letters/letter_2.png'
import letter3 from '../letters/letter_3.png'
import letter4 from '../letters/letter_4.png'
import letter5 from '../letters/letter_5.png'
import letter6 from '../letters/letter_6.png'
import letter7 from '../letters/letter_7.png'
import letter8 from '../letters/letter_8.png'
import letter9 from '../letters/letter_9.png'
import letter10 from '../letters/letter_10.png'

const About = () => {
  const [selectedLetter, setSelectedLetter] = useState(null)
  const [modalVisible, setModalVisible] = useState(false)

  const letters = [
    { id: 1, image: letter1, title: 'PyPI Confirmation #1' },
    { id: 2, image: letter2, title: 'PyPI Confirmation #2' },
    { id: 3, image: letter3, title: 'PyPI Confirmation #3' },
    { id: 4, image: letter4, title: 'PyPI Confirmation #4' },
    { id: 5, image: letter5, title: 'PyPI Confirmation #5' },
    { id: 6, image: letter6, title: 'PyPI Confirmation #6' },
    { id: 7, image: letter7, title: 'PyPI Confirmation #7' },
    { id: 8, image: letter8, title: 'PyPI Confirmation #8' },
    { id: 9, image: letter9, title: 'PyPI Confirmation #9' },
    { id: 10, image: letter10, title: 'PyPI Confirmation #10' },
  ]

  const handleLetterClick = (letter) => {
    setSelectedLetter(letter)
    setModalVisible(true)
  }

  return (
    <div className="about-page">
      {/* Hero Section */}
      <div className="about-hero">
        <div className="about-hero-content">
          <Space size={[8, 8]} wrap className="about-hero-tags">
            <Tag color="#13c2c2" className="about-hero-tag">
              <TrophyOutlined /> ICECCS 2025
            </Tag>
            <Tag color="#722ed1" className="about-hero-tag">
              <TrophyOutlined /> ICSE 2026
            </Tag>
            <Tag color="#eb2f96" className="about-hero-tag">
              <TrophyOutlined /> USENIX Security 2026
            </Tag>
            <Tag color="#1890ff" className="about-hero-tag">
              <TrophyOutlined /> WWW 2026
            </Tag>
            <Tag color="#f5222d" className="about-hero-tag">
              <TrophyOutlined /> FSE 2025
            </Tag>
            <Tag color="#52c41a" className="about-hero-tag">
              <TrophyOutlined /> ASE 2023
            </Tag>
          </Space>
          <Title level={1} className="about-hero-title">
            About MaliVerse
          </Title>
          <Paragraph className="about-hero-description">
            A comprehensive malicious package intelligence platform powered by Honeywen with real-world impact in software supply chain security
          </Paragraph>
        </div>
      </div>

      {/* Research Publications Section */}
      <div className="about-section research-publications-section">
        <div className="section-header">
          <Title level={2} className="section-title">
            <FileTextOutlined /> Research Publications
          </Title>
          <Paragraph className="section-description">
            Our platform is powered by cutting-edge research published at top-tier security and software engineering venues
          </Paragraph>
        </div>

        <div className="publications-list">
          {/* Evolaris - ICECCS 2025 */}
          <Card className="publication-card" bordered={false}>
            <div className="publication-content">
              <div className="publication-venue">
                <Tag color="#13c2c2" className="venue-tag">
                  <TrophyOutlined /> ICECCS 2025
                </Tag>
                <Button
                  type="link"
                  icon={<LinkOutlined />}
                  href="https://www.alphaxiv.org/abs/2510.04689"
                  target="_blank"
                  className="publication-link"
                >
                  Paper Link
                </Button>
              </div>
              <Title level={3} className="publication-title">
                Evolaris: A Roadmap to Self-evolving Software Intelligence Management
              </Title>
              <Paragraph className="publication-authors">
                Chengwei Liu, Wenbo Guo, Yuxin Zhang, Limin Wang, Sen Chen, Lei Bu, Yang Liu
              </Paragraph>
              <Paragraph className="publication-abstract">
                This paper presents <Text strong>Evolaris</Text>, a comprehensive roadmap for self-evolving software intelligence management.
                The framework provides a systematic approach to managing and evolving software intelligence systems for enhanced security and efficiency.
              </Paragraph>
              <div className="publication-citation">
                <pre className="citation-code">
{`@inproceedings{liu2025evolaris,
  title={Evolaris: A Roadmap to Self-evolving Software Intelligence Management},
  author={Liu, Chengwei and Guo, Wenbo and Zhang, Yuxin and Wang, Limin and Chen, Sen and Bu, Lei and Liu, Yang},
  booktitle={International Conference on Engineering of Complex Computer Systems},
  pages={515--520},
  year={2025},
  organization={Springer}
}`}
                </pre>
              </div>
            </div>
          </Card>

          {/* PyGuard - USENIX Security 2026 */}
          <Card className="publication-card" bordered={false}>
            <div className="publication-content">
              <div className="publication-venue">
                <Tag color="#eb2f96" className="venue-tag">
                  <TrophyOutlined /> USENIX Security 2026
                </Tag>
                <Button
                  type="link"
                  icon={<LinkOutlined />}
                  href="https://www.alphaxiv.org/abs/2601.16463"
                  target="_blank"
                  className="publication-link"
                >
                  Paper Link
                </Button>
              </div>
              <Title level={3} className="publication-title">
                Cutting the Gordian Knot: Detecting Malicious PyPI Packages via a Knowledge-Mining Framework
              </Title>
              <Paragraph className="publication-authors">
                Wenbo Guo, Chengwei Liu, Ming Kang, Yiran Zhang, Jiahui Wu, Zhengzi Xu, Vinay Sachidananda, Yang Liu
              </Paragraph>
              <Paragraph className="publication-abstract">
                This paper presents <Text strong>PyGuard</Text>, a knowledge-mining framework that systematically detects malicious packages in PyPI.
                By leveraging domain knowledge and intelligent analysis, PyGuard achieves high precision in identifying previously unknown threats in the Python ecosystem.
              </Paragraph>
              <div className="publication-citation">
                <pre className="citation-code">
{`@inproceedings{guo2026pyguard,
  title={Cutting the Gordian Knot: Detecting Malicious PyPI Packages via a Knowledge-Mining Framework},
  author={Guo, Wenbo and Liu, Chengwei and Kang, Ming and Zhang, Yiran and Wu, Jiahui and Xu, Zhengzi and Sachidananda, Vinay and Liu, Yang},
  booktitle={Proceedings of the 35th USENIX Security Symposium (USENIX Security)},
  year={2026},
  organization={USENIX Association}
}`}
                </pre>
              </div>
            </div>
          </Card>

          {/* IntelliRadar - ICSE 2026 */}
          <Card className="publication-card" bordered={false}>
            <div className="publication-content">
              <div className="publication-venue">
                <Tag color="#722ed1" className="venue-tag">
                  <TrophyOutlined /> ICSE 2026
                </Tag>
                <Button
                  type="link"
                  icon={<LinkOutlined />}
                  href="https://www.alphaxiv.org/abs/2409.15049"
                  target="_blank"
                  className="publication-link"
                >
                  Paper Link
                </Button>
              </div>
              <Title level={3} className="publication-title">
                IntelliRadar: A Comprehensive Platform to Pinpoint Malicious Packages from Cyber Intelligence
              </Title>
              <Paragraph className="publication-authors">
                Wenbo Guo, Chengwei Liu, Limin Wang, Yiran Zhang, Jiahui Wu, Zhengzi Xu, Yang Liu
              </Paragraph>
              <Paragraph className="publication-abstract">
                This paper introduces <Text strong>IntelliRadar</Text>, a comprehensive threat intelligence platform that monitors 24+ security sources
                to identify malicious packages. It achieves 97.91% precision while identifying 7,542 more malicious packages than OSV and 12,684 more than Snyk.
              </Paragraph>
              <div className="publication-citation">
                <pre className="citation-code">
{`@inproceedings{guo2026intelliradar,
  title={IntelliRadar: A Comprehensive Platform to Pinpoint Malicious Packages from Cyber Intelligence},
  author={Guo, Wenbo and Liu, Chengwei and Wang, Limin and Zhang, Yiran and Wu, Jiahui and Xu, Zhengzi and Liu, Yang},
  booktitle={Proceedings of the 48th IEEE/ACM International Conference on Software Engineering (ICSE)},
  year={2026},
  organization={IEEE/ACM}
}`}
                </pre>
              </div>
            </div>
          </Card>

          {/* Automated Environment Extraction - FSE 2025 */}
          <Card className="publication-card" bordered={false}>
            <div className="publication-content">
              <div className="publication-venue">
                <Tag color="#f5222d" className="venue-tag">
                  <TrophyOutlined /> FSE 2025
                </Tag>
                <Button
                  type="link"
                  icon={<LinkOutlined />}
                  href="https://dl.acm.org/doi/pdf/10.1145/3696630.3730568"
                  target="_blank"
                  className="publication-link"
                >
                  Paper Link
                </Button>
              </div>
              <Title level={3} className="publication-title">
                Automated Environment Extraction for Malicious Package Validation: Leveraging Threat Intelligence
              </Title>
              <Paragraph className="publication-authors">
                Wenbo Guo, Limin Wang, Yiran Zhang, Zhengzi Xu, Jiahui Wu
              </Paragraph>
              <Paragraph className="publication-abstract">
                This paper presents an automated approach for extracting execution environments for malicious package validation.
                By leveraging threat intelligence, the framework enables efficient and accurate validation of suspected malicious packages.
              </Paragraph>
              <div className="publication-citation">
                <pre className="citation-code">
{`@inproceedings{guo2025automated,
  title={Automated Environment Extraction for Malicious Package Validation: Leveraging Threat Intelligence},
  author={Guo, Wenbo and Wang, Limin and Zhang, Yiran and Xu, Zhengzi and Wu, Jiahui},
  booktitle={Proceedings of the 33rd ACM International Conference on the Foundations of Software Engineering},
  pages={1756--1759},
  year={2025}
}`}
                </pre>
              </div>
            </div>
          </Card>

          {/* IntelGuard - WWW 2026 */}
          <Card className="publication-card" bordered={false}>
            <div className="publication-content">
              <div className="publication-venue">
                <Tag color="#1890ff" className="venue-tag">
                  <TrophyOutlined /> WWW 2026
                </Tag>
                <Button
                  type="link"
                  icon={<LinkOutlined />}
                  href="https://www.alphaxiv.org/abs/2601.16458"
                  target="_blank"
                  className="publication-link"
                >
                  Paper Link
                </Button>
              </div>
              <Title level={3} className="publication-title">
                Bridging Expert Reasoning and LLM Detection: A Knowledge-Driven Framework for Malicious Packages
              </Title>
              <Paragraph className="publication-authors">
                Wenbo Guo, Shiwen Song, Jiaxun Guo, Zhengzi Xu, Chengwei Liu, Haoran Ou, Mengmeng Ge, Yang Liu
              </Paragraph>
              <Paragraph className="publication-abstract">
                This paper introduces <Text strong>IntelGuard</Text>, a novel framework that bridges expert security reasoning with Large Language Model (LLM)
                capabilities for malicious package detection. The knowledge-driven approach enhances detection accuracy while maintaining interpretability.
              </Paragraph>
              <div className="publication-citation">
                <pre className="citation-code">
{`@inproceedings{guo2026intelguard,
  title={Bridging Expert Reasoning and LLM Detection: A Knowledge-Driven Framework for Malicious Packages},
  author={Guo, Wenbo and Song, Shiwen and Guo, Jiaxun and Xu, Zhengzi and Liu, Chengwei and Ou, Haoran and Ge, Mengmeng and Liu, Yang},
  booktitle={Proceedings of the ACM Web Conference 2026 (WWW)},
  year={2026},
  organization={ACM}
}`}
                </pre>
              </div>
            </div>
          </Card>

          {/* Empirical Study - ASE 2023 */}
          <Card className="publication-card" bordered={false}>
            <div className="publication-content">
              <div className="publication-venue">
                <Tag color="#52c41a" className="venue-tag">
                  <TrophyOutlined /> ASE 2023
                </Tag>
                <Button
                  type="link"
                  icon={<LinkOutlined />}
                  href="https://www.alphaxiv.org/abs/2309.11021"
                  target="_blank"
                  className="publication-link"
                >
                  Paper Link
                </Button>
              </div>
              <Title level={3} className="publication-title">
                An Empirical Study of Malicious Code in PyPI Ecosystem
              </Title>
              <Paragraph className="publication-authors">
                Wenbo Guo, Zhengzi Xu, Chengwei Liu, Cheng Huang, Yong Fang, Yang Liu
              </Paragraph>
              <Paragraph className="publication-abstract">
                This paper presents a comprehensive empirical study analyzing malicious code patterns in the PyPI ecosystem.
                The research provides valuable insights into attack techniques, malware characteristics, and defense strategies for Python package security.
              </Paragraph>
              <div className="publication-citation">
                <pre className="citation-code">
{`@inproceedings{guo2023empirical,
  title={An Empirical Study of Malicious Code in PyPI Ecosystem},
  author={Guo, Wenbo and Xu, Zhengzi and Liu, Chengwei and Huang, Cheng and Fang, Yong and Liu, Yang},
  booktitle={2023 38th IEEE/ACM International Conference on Automated Software Engineering (ASE)},
  pages={166--177},
  year={2023},
  organization={IEEE}
}`}
                </pre>
              </div>
            </div>
          </Card>
        </div>
      </div>

      {/* Detection Platform Achievements */}
      <div className="about-section achievements-section">
        <div className="section-header">
          <Title level={2} className="section-title">
            <RocketOutlined /> Knowledge-Driven Detection Platform
          </Title>
          <Paragraph className="section-description">
            Real-world impact through continuous monitoring and community collaboration
          </Paragraph>
        </div>

        <Row gutter={[24, 24]} className="achievements-grid">
          <Col xs={24} md={8}>
            <Card className="achievement-card" hoverable bordered={false}>
              <div className="achievement-icon-wrapper">
                <div className="achievement-icon" style={{ background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)' }}>
                  <SafetyCertificateOutlined />
                </div>
              </div>
              <Statistic
                title="New Malicious Packages Detected"
                value={500}
                suffix="+"
                valueStyle={{ color: '#667eea', fontSize: '42px', fontWeight: 'bold' }}
                className="achievement-stat"
              />
              <Paragraph className="achievement-description">
                Our platform has successfully identified over 500 previously unknown malicious packages through 
                automated monitoring and intelligent analysis
              </Paragraph>
            </Card>
          </Col>

          <Col xs={24} md={8}>
            <Card className="achievement-card" hoverable bordered={false}>
              <div className="achievement-icon-wrapper">
                <div className="achievement-icon" style={{ background: 'linear-gradient(135deg, #52c41a 0%, #73d13d 100%)' }}>
                  <MailOutlined />
                </div>
              </div>
              <Statistic
                title="PyPI Confirmations Received"
                value={500}
                suffix="+"
                valueStyle={{ color: '#52c41a', fontSize: '42px', fontWeight: 'bold' }}
                className="achievement-stat"
              />
              <Paragraph className="achievement-description">
                Received over 500 confirmation responses from PyPI maintainers, validating the accuracy of our 
                malicious package reports and leading to their removal
              </Paragraph>
            </Card>
          </Col>

          <Col xs={24} md={8}>
            <Card className="achievement-card" hoverable bordered={false}>
              <div className="achievement-icon-wrapper">
                <div className="achievement-icon" style={{ background: 'linear-gradient(135deg, #fa8c16 0%, #faad14 100%)' }}>
                  <GlobalOutlined />
                </div>
              </div>
              <Statistic
                title="Malicious Packages in Mirrors"
                value={2000}
                suffix="+"
                valueStyle={{ color: '#fa8c16', fontSize: '42px', fontWeight: 'bold' }}
                className="achievement-stat"
              />
              <Paragraph className="achievement-description">
                Detected over 2,000 malicious packages in downstream mirrors (Tsinghua, Tencent, Douban, etc.) 
                and received confirmations from mirror maintainers
              </Paragraph>
            </Card>
          </Col>
        </Row>
      </div>

      {/* Open Source Resources Section */}
      <div className="about-section opensource-section">
        <div className="section-header">
          <Title level={2} className="section-title">
            <GithubOutlined /> Open Source Resources
          </Title>
          <Paragraph className="section-description">
            Contributing to the security community with open-source datasets and tools
          </Paragraph>
        </div>

        <Card className="opensource-card-horizontal" bordered={false}>
          <Row gutter={[48, 24]} align="middle">
            <Col xs={24} md={4}>
              <div className="opensource-icon-wrapper">
                <div className="opensource-icon">
                  <DatabaseOutlined />
                </div>
              </div>
            </Col>
            <Col xs={24} md={12}>
              <Title level={3} className="opensource-title">
                PyPI Malicious Package Registry
              </Title>
              <Paragraph className="opensource-description">
                A comprehensive open-source dataset containing over <Text strong style={{ color: '#eb2f96' }}>10,000+</Text> verified
                malicious PyPI packages. This continuously updated registry serves as a valuable resource for security researchers
                and organizations seeking to protect their software supply chains.
              </Paragraph>
              <Space size="large" className="opensource-tags">
                <Tag color="#eb2f96">10,000+ Packages</Tag>
                <Tag color="#52c41a">Actively Maintained</Tag>
                <Tag color="#1890ff">Continuously Updated</Tag>
              </Space>
            </Col>
            <Col xs={24} md={8}>
              <div className="opensource-actions-horizontal">
                <Button
                  type="primary"
                  size="large"
                  icon={<GithubOutlined />}
                  href="https://github.com/lxyeternal/pypi_malregistry"
                  target="_blank"
                  className="opensource-button"
                  block
                >
                  View on GitHub
                </Button>
              </div>
            </Col>
          </Row>
        </Card>
      </div>

      {/* Confirmation Letters Section */}
      <div className="about-section letters-section">
        <div className="section-header">
          <Title level={2} className="section-title">
            <MailOutlined /> Official Confirmations & Responses
          </Title>
          <Paragraph className="section-description">
            Evidence of real-world impact through official confirmations from PyPI maintainers and mirror administrators
          </Paragraph>
        </div>

        <div className="letters-grid">
          {letters.map((letter) => (
            <Card
              key={letter.id}
              className="letter-card"
              hoverable
              bordered={false}
              onClick={() => handleLetterClick(letter)}
              cover={
                <div className="letter-image-wrapper">
                  <img 
                    alt={letter.title} 
                    src={letter.image}
                    className="letter-image"
                  />
                  <div className="letter-overlay">
                    <Button type="primary" icon={<LinkOutlined />}>
                      View Full Letter
                    </Button>
                  </div>
                </div>
              }
            >
              <Card.Meta
                title={letter.title}
                description={`Official confirmation letter #${letter.id}`}
              />
            </Card>
          ))}
        </div>
      </div>

      {/* Modal for viewing full letter */}
      <Modal
        open={modalVisible}
        onCancel={() => setModalVisible(false)}
        footer={null}
        width="90%"
        style={{ maxWidth: '1200px' }}
        centered
        className="letter-modal"
      >
        {selectedLetter && (
          <div className="letter-modal-content">
            <Title level={3} style={{ textAlign: 'center', marginBottom: 24 }}>
              {selectedLetter.title}
            </Title>
            <Image
              src={selectedLetter.image}
              alt={selectedLetter.title}
              style={{ width: '100%' }}
              preview={false}
            />
          </div>
        )}
      </Modal>
    </div>
  )
}

export default About

