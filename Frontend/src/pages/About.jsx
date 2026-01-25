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
  LinkOutlined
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
            <Tag color="#722ed1" className="about-hero-tag">
              <TrophyOutlined /> ICSE 2026
            </Tag>
            <Tag color="#eb2f96" className="about-hero-tag">
              <TrophyOutlined /> USENIX Security 2026
            </Tag>
            <Tag color="#1890ff" className="about-hero-tag">
              <TrophyOutlined /> WWW 2026
            </Tag>
          </Space>
          <Title level={1} className="about-hero-title">
            About MaliVerse
          </Title>
          <Paragraph className="about-hero-description">
            A comprehensive platform powered by cutting-edge research published at top-tier venues (ICSE, USENIX Security, WWW) with real-world impact in malicious package detection
          </Paragraph>
        </div>
      </div>

      {/* Research Paper Section */}
      <div className="about-section research-section">
        <Card className="research-card" bordered={false}>
          <div className="research-header">
            <div className="research-badge">
              <Tag color="#722ed1" className="research-badge-tag">
                <FileTextOutlined /> ICSE 2026
              </Tag>
            </div>
            <Title level={2} className="research-title">
              IntelliRadar: A Comprehensive Platform to Pinpoint Malicious Packages from Cyber Intelligence
            </Title>
          </div>

          <div className="research-content">
            <Row gutter={[32, 32]}>
              <Col xs={24} lg={16}>
                <div className="research-description">
                  <Paragraph className="research-abstract">
                    Our platform is based on our research accepted at <Text strong style={{ color: '#722ed1' }}>ICSE 2026</Text>, 
                    the premier international conference on software engineering. Malicious packages in public registries pose serious 
                    threats to software supply chain security. While current software component analysis (SCA) tools rely on databases 
                    like OSV and Snyk to detect these threats, these databases suffer from delayed updates and incomplete coverage, 
                    missing intelligence from unstructured sources like social media and developer forums where new threats are often first reported.
                  </Paragraph>

                  <div className="research-highlights">
                    <Title level={4}>Key Research Contributions</Title>
                    <div className="highlight-item">
                      <CheckCircleOutlined className="highlight-icon" />
                      <div>
                        <Text strong>Comprehensive Intelligence Collection</Text>
                        <br />
                        <Text type="secondary">Exhaustively searching and snowballing public sources, incorporating LLMs with domain-specialized prompts to ensure comprehensive collection from diverse unstructured sources</Text>
                      </div>
                    </div>
                    <div className="highlight-item">
                      <CheckCircleOutlined className="highlight-icon" />
                      <div>
                        <Text strong>Superior Coverage & Timeliness</Text>
                        <br />
                        <Text type="secondary">Identifies 7,542 more malicious packages than OSV and 12,684 more than Snyk, with 76.6% of NPM and 70.3% of PyPI components collected earlier than Snyk</Text>
                      </div>
                    </div>
                    <div className="highlight-item">
                      <CheckCircleOutlined className="highlight-icon" />
                      <div>
                        <Text strong>High Performance & Cost-Efficiency</Text>
                        <br />
                        <Text type="secondary">Achieves 97.91% precision with only $0.003 per intelligence piece and $7 per month for continuous monitoring</Text>
                      </div>
                    </div>
                  </div>

                  <div className="research-citation">
                    <Title level={4}><FileTextOutlined /> Citation</Title>
                    <pre className="bibtex-code">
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
              </Col>

              <Col xs={24} lg={8}>
                <div className="research-stats">
                  <Card className="stat-highlight-card" bordered={false}>
                    <Statistic
                      title="Intelligence Sources Monitored"
                      value={24}
                      prefix={<GlobalOutlined />}
                      suffix="+"
                      valueStyle={{ color: '#722ed1', fontSize: '36px', fontWeight: 'bold' }}
                    />
                  </Card>
                  <Card className="stat-highlight-card" bordered={false}>
                    <Statistic
                      title="Malicious Packages Database"
                      value={40000}
                      prefix={<SafetyCertificateOutlined />}
                      suffix="+"
                      valueStyle={{ color: '#13c2c2', fontSize: '36px', fontWeight: 'bold' }}
                    />
                  </Card>
                  <Card className="stat-highlight-card" bordered={false}>
                    <Statistic
                      title="Detection Precision"
                      value={97.91}
                      prefix={<CheckCircleOutlined />}
                      suffix="%"
                      valueStyle={{ color: '#52c41a', fontSize: '36px', fontWeight: 'bold' }}
                    />
                  </Card>
                  
                  <div className="research-actions" style={{ marginTop: '24px' }}>
                    <Button 
                      type="primary" 
                      size="large" 
                      icon={<FileTextOutlined />}
                      href="https://arxiv.org/pdf/2409.15049"
                      target="_blank"
                      className="research-button"
                      block
                    >
                      Read Full Paper on arXiv
                    </Button>
                  </div>
                </div>
              </Col>
            </Row>
          </div>
        </Card>
      </div>

      {/* Related Research Section */}
      <div className="about-section related-research-section">
        <div className="section-header">
          <Title level={2} className="section-title">
            <FileTextOutlined /> Related Research Publications
          </Title>
          <Paragraph className="section-description">
            Our platform is supported by multiple research publications at top-tier security and software engineering venues
          </Paragraph>
        </div>

        <Row gutter={[24, 24]}>
          {/* PyGuard - USENIX Security 2026 */}
          <Col xs={24} lg={12}>
            <Card className="related-paper-card" bordered={false}>
              <div className="paper-header">
                <Tag color="#eb2f96" className="paper-venue-tag">
                  <TrophyOutlined /> USENIX Security 2026
                </Tag>
              </div>
              <Title level={4} className="paper-title">
                Cutting the Gordian Knot: Detecting Malicious PyPI Packages via a Knowledge-Mining Framework
              </Title>
              <Paragraph className="paper-authors" type="secondary">
                Chengwei Liu, Jiahui Wu, Ming Kang, Vinay Sachidananda, Wenbo Guo, Yang Liu, Yiran Zhang, Zhengzi Xu
              </Paragraph>
              <Paragraph className="paper-abstract">
                This paper presents <Text strong>PyGuard</Text>, a knowledge-mining framework that systematically detects malicious packages in PyPI.
                By leveraging domain knowledge and intelligent analysis, PyGuard achieves high precision in identifying previously unknown threats
                in the Python ecosystem.
              </Paragraph>
              <div className="paper-citation">
                <Text strong style={{ fontSize: '12px', color: '#722ed1' }}>
                  <FileTextOutlined /> BibTeX Citation
                </Text>
                <pre className="bibtex-code-small">
{`@inproceedings{liu2026pyguard,
  title={Cutting the Gordian Knot: Detecting Malicious
         PyPI Packages via a Knowledge-Mining Framework},
  author={Liu, Chengwei and Wu, Jiahui and Kang, Ming
          and Sachidananda, Vinay and Guo, Wenbo
          and Liu, Yang and Zhang, Yiran and Xu, Zhengzi},
  booktitle={Proceedings of the 35th USENIX Security
             Symposium (USENIX Security)},
  year={2026},
  organization={USENIX Association}
}`}
                </pre>
              </div>
            </Card>
          </Col>

          {/* IntelGuard - WWW 2026 */}
          <Col xs={24} lg={12}>
            <Card className="related-paper-card" bordered={false}>
              <div className="paper-header">
                <Tag color="#1890ff" className="paper-venue-tag">
                  <TrophyOutlined /> WWW 2026
                </Tag>
              </div>
              <Title level={4} className="paper-title">
                Bridging Expert Reasoning and LLM Detection: A Knowledge-Driven Framework for Malicious Packages
              </Title>
              <Paragraph className="paper-authors" type="secondary">
                Wenbo Guo, Shiwen Song, Jiaxun Guo, Zhengzi Xu, Chengwei Liu, Haoran Ou, Mengmeng Ge, Yang Liu
              </Paragraph>
              <Paragraph className="paper-abstract">
                This paper introduces <Text strong>IntelGuard</Text>, a novel framework that bridges expert security reasoning with Large Language Model (LLM)
                capabilities for malicious package detection. The knowledge-driven approach enhances detection accuracy while maintaining interpretability.
              </Paragraph>
              <div className="paper-citation">
                <Text strong style={{ fontSize: '12px', color: '#722ed1' }}>
                  <FileTextOutlined /> BibTeX Citation
                </Text>
                <pre className="bibtex-code-small">
{`@inproceedings{guo2026intelguard,
  title={Bridging Expert Reasoning and LLM Detection:
         A Knowledge-Driven Framework for
         Malicious Packages},
  author={Guo, Wenbo and Song, Shiwen and Guo, Jiaxun
          and Xu, Zhengzi and Liu, Chengwei
          and Ou, Haoran and Ge, Mengmeng and Liu, Yang},
  booktitle={Proceedings of the ACM Web
             Conference 2026 (WWW)},
  year={2026},
  organization={ACM}
}`}
                </pre>
              </div>
            </Card>
          </Col>
        </Row>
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

